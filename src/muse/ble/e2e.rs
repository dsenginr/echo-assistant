//! End to end: `dotdot muse pair` (the real [`pair`] flow, [`GattRadio`], the
//! real [`GattServer`] and [`SetupController`]) against a fake BlueZ on a
//! private `dbus-daemon`, with a phone-side client that writes the RX
//! characteristic and reads TX notifications. Skipped (with a message) when
//! `dbus-daemon` is not installed.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use serde_json::{Value, json};
use tokio::time::timeout;
use zbus::message::Type as MessageType;
use zbus::zvariant::OwnedValue;
use zbus::{Connection, MatchRule, MessageStream};

use super::crypto::mobile::{MobileClient, s, vector};
use super::framing::{ChunkAssembler, encode_chunks};
use super::gatt::tests::{Fake, Seen, connect, options, serve_fake, start_bus};
use super::gatt::{GATT_CHRC_IFACE, RX_PATH, TX_PATH};
use super::setup::{BoxFuture, Network, WifiEntry};
use crate::muse::api::{DeviceTokens, Vm};
use crate::muse::cli::{EXIT_FAILURE, EXIT_OK};
use crate::muse::pair::{Finish, GattRadio, Indicator, PairArgs, pair};
use crate::muse::service::Account;
use crate::muse::state::{StateStore, sdk_token_hint};

const STEP: Duration = Duration::from_secs(20);
const MTU: u16 = 185;

struct Online;

impl Network for Online {
    fn is_online(&self) -> BoxFuture<'_, bool> {
        Box::pin(async { true })
    }
    fn current_connection(&self) -> BoxFuture<'_, WifiEntry> {
        Box::pin(async { WifiEntry::current(Some("HomeNet".into())) })
    }
}

struct VmAccount {
    checked: Mutex<Vec<String>>,
}

impl Account for VmAccount {
    async fn fetch_vms(&self, access_token: &str, _root: &str) -> (Vec<Vm>, Option<u16>) {
        self.checked.lock().unwrap().push(access_token.to_string());
        (
            vec![Vm {
                vm_url: "wss://vm.example".into(),
                vm_auth_token: "vm-secret".into(),
                vm_name: "main".into(),
                vm_id: "vm-1".into(),
                is_default: true,
            }],
            Some(200),
        )
    }
    async fn refresh_device_token(
        &self,
        _refresh_token: &str,
        _device_id: &str,
        _root: &str,
        _sdk_token: Option<&str>,
    ) -> (Option<DeviceTokens>, Option<u16>) {
        (None, None)
    }
}

#[derive(Default)]
struct Recorder(Mutex<Vec<String>>);

impl Indicator for Recorder {
    fn opened(&self, window: Duration) {
        self.0
            .lock()
            .unwrap()
            .push(format!("opened {}", window.as_secs()));
    }
    fn finished(&self, how: Finish) {
        self.0.lock().unwrap().push(format!("finished {how:?}"));
    }
}

/// The phone: writes framed messages to RX, reads framed notifications on TX.
struct Phone {
    bus: Connection,
    device: zbus::names::OwnedUniqueName,
    tx: MessageStream,
    assembler: ChunkAssembler,
}

impl Phone {
    async fn new(bus: Connection, device: zbus::names::OwnedUniqueName) -> Phone {
        let rule = MatchRule::builder()
            .msg_type(MessageType::Signal)
            .path(TX_PATH)
            .unwrap()
            .interface("org.freedesktop.DBus.Properties")
            .unwrap()
            .member("PropertiesChanged")
            .unwrap()
            .build();
        let tx = MessageStream::for_match_rule(rule, &bus, None)
            .await
            .unwrap();
        let phone = Phone {
            bus,
            device,
            tx,
            assembler: ChunkAssembler::default(),
        };
        phone.call(TX_PATH, "StartNotify", &()).await;
        phone
    }

    async fn call<B>(&self, path: &str, method: &str, body: &B)
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
    {
        self.bus
            .call_method(
                Some(self.device.clone()),
                path,
                Some(GATT_CHRC_IFACE),
                method,
                body,
            )
            .await
            .unwrap();
    }

    async fn send(&self, message: &Value) {
        let bytes = serde_json::to_vec(message).unwrap();
        for packet in encode_chunks(&bytes, MTU).unwrap() {
            self.call(RX_PATH, "WriteValue", &(packet, options(Some(MTU), true)))
                .await;
        }
    }

    async fn recv(&mut self) -> Value {
        loop {
            let msg = self.tx.next().await.unwrap().unwrap();
            let (_iface, changed, _): (String, HashMap<String, OwnedValue>, Vec<String>) =
                msg.body().deserialize().unwrap();
            let Some(value) = changed.get("Value") else {
                continue;
            };
            let packet = Vec::<u8>::try_from(value.clone()).unwrap();
            if let Some(message) = self.assembler.feed(&packet) {
                return serde_json::from_slice(&message).unwrap();
            }
        }
    }

    /// Read sealed messages until the status `want`; every status seen.
    async fn statuses_until(&mut self, mobile: &MobileClient, want: &str) -> Vec<String> {
        let mut seen = Vec::new();
        loop {
            let message = self.recv().await;
            if message["type"] != "pairing_encrypted" {
                continue;
            }
            let opened = mobile.open(&message);
            if opened["type"] == "status" {
                let status = opened["status"].as_str().unwrap().to_string();
                seen.push(status.clone());
                if status == want {
                    return seen;
                }
            }
        }
    }
}

async fn wait_for(fake: &Fake, pred: impl Fn(&[String]) -> bool) {
    loop {
        let notified = fake.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if pred(&fake.seen.lock().unwrap().calls) {
            return;
        }
        notified.await;
    }
}

fn token_free(text: &str) {
    for secret in ["device-access", "device-refresh", "vm-secret", "mgst_"] {
        assert!(!text.contains(secret), "output leaks {secret}");
    }
}

#[tokio::test]
async fn muse_pair_end_to_end_over_a_fake_bluez() {
    let Some(bus) = start_bus() else {
        eprintln!("skipping: dbus-daemon is not available");
        return;
    };
    let fake_conn = connect(&bus).await;
    let fake = Fake {
        seen: Arc::new(Mutex::new(Seen {
            alias: "orig-alias".into(),
            pairable: true,
            ..Seen::default()
        })),
        notify: Arc::new(tokio::sync::Notify::new()),
        fail_adv: false,
    };
    serve_fake(&fake_conn, &fake).await;
    let device_conn = connect(&bus).await;
    let device_name = device_conn.unique_name().unwrap().to_owned();

    let dir = tempfile::tempdir().unwrap();
    let store = StateStore::new(dir.path().join("muse"));
    let account = Arc::new(VmAccount {
        checked: Mutex::default(),
    });
    let recorder = Arc::new(Recorder::default());
    let sdk_token = format!("mgst_{}A", "a".repeat(42));

    let pairing = {
        let store = store.clone();
        let account = account.clone();
        let recorder = recorder.clone();
        let sdk_token = sdk_token.clone();
        let radio = GattRadio::new(device_conn).with_adapter_wait(Duration::from_secs(2));
        tokio::spawn(async move {
            let said = Mutex::new(String::new());
            let report = pair(
                PairArgs {
                    force: false,
                    window: Duration::from_secs(120),
                },
                store,
                Some(sdk_token),
                account,
                Arc::new(Online),
                &radio,
                &*recorder,
                std::future::pending(),
                &|text| said.lock().unwrap().push_str(text),
            )
            .await;
            (report, said.into_inner().unwrap())
        })
    };

    // The phone: wait for the GATT application and the advertisement.
    timeout(
        STEP,
        wait_for(&fake, |c| {
            c.iter().any(|l| l.starts_with("RegisterApplication"))
                && c.iter().any(|l| l.starts_with("RegisterAdvertisement"))
        }),
    )
    .await
    .expect("the device did not register with BlueZ");
    assert_eq!(
        fake.seen.lock().unwrap().alias.len(),
        "MuseGadget".len() + 6
    );
    assert!(!fake.seen.lock().unwrap().pairable);

    let v = vector("community_app_gadget_v5");
    let mut mobile =
        MobileClient::from_scalar_hex(&s(&v, "mobile_private_scalar_hex"), &s(&v, "mobile_nonce"));
    let mut phone = Phone::new(fake_conn.clone(), device_name).await;

    timeout(STEP, async {
        phone.send(&mobile.hello()).await;
        let ready = phone.recv().await;
        assert_eq!(ready["type"], "pairing_ready");
        mobile.accept_ready(&ready);
        phone
            .send(&mobile.seal(&json!({"action": "pairing_client_finished"})))
            .await;
        let seen = phone.statuses_until(&mobile, "pairing_confirmed").await;
        assert_eq!(seen, ["pairing_confirmed"]);

        phone
            .send(&mobile.seal(&json!({
                "action": "provision_v2",
                "ssid": "HomeNet",
                "password": "",
                "access_token": "device-access",
                "refresh_token": "device-refresh",
                "token_type": "device",
                "username": "someone",
                "api_url": "https://hatch-api.meta.ai",
                "api_url_v2": "https://api.muse.ai",
                "noise_host": "hatch.metaaivm.com",
                "preferred_vm_id": "vm-1",
            })))
            .await;
        let seen = phone.statuses_until(&mobile, "auth_ok").await;
        assert_eq!(seen.last().map(String::as_str), Some("auth_ok"));
    })
    .await
    .expect("the phone-side exchange did not finish");

    let (report, said) = timeout(STEP, pairing).await.unwrap().unwrap();
    assert_eq!(report.code, EXIT_OK, "{report:?}");
    assert!(report.stdout.starts_with("Paired."), "{}", report.stdout);
    assert!(report.stdout.contains("30 seconds"));
    assert!(said.contains("MuseGadget"), "{said}");
    token_free(&report.stdout);
    token_free(&report.stderr);
    token_free(&said);

    // The pairing is saved and the VM lookup used the device token.
    let saved = store.load_pairing().unwrap().expect("pairing saved");
    assert_eq!(saved.access_token, "device-access");
    assert_eq!(saved.problem(), None);
    assert_eq!(saved.preferred_vm_id(), Some("vm-1"));
    assert_eq!(
        saved.sdk_token_hint.as_deref(),
        Some(sdk_token_hint(Some(&sdk_token)).as_str())
    );
    assert_eq!(*account.checked.lock().unwrap(), ["device-access"]);
    assert_eq!(
        *recorder.0.lock().unwrap(),
        ["opened 120".to_string(), "finished Success".to_string()]
    );

    // BlueZ was left as it was found.
    wait_for(&fake, |c| {
        c.iter().any(|l| l.starts_with("UnregisterApplication"))
            && c.iter().any(|l| l.starts_with("UnregisterAdvertisement"))
    })
    .await;
    assert_eq!(fake.seen.lock().unwrap().alias, "orig-alias");
}

#[tokio::test]
async fn muse_pair_window_closes_and_cancels_cleanly_over_a_fake_bluez() {
    let Some(bus) = start_bus() else {
        eprintln!("skipping: dbus-daemon is not available");
        return;
    };
    let fake_conn = connect(&bus).await;
    let fake = Fake {
        seen: Arc::new(Mutex::new(Seen::default())),
        notify: Arc::new(tokio::sync::Notify::new()),
        fail_adv: false,
    };
    serve_fake(&fake_conn, &fake).await;

    let dir = tempfile::tempdir().unwrap();
    let store = StateStore::new(dir.path().join("muse"));
    let account = Arc::new(VmAccount {
        checked: Mutex::default(),
    });
    let recorder = Recorder::default();
    let cancel = Arc::new(tokio::sync::Notify::new());
    let radio = GattRadio::new(connect(&bus).await);

    let run = {
        let cancel = cancel.clone();
        let store = store.clone();
        async move {
            pair(
                PairArgs {
                    force: false,
                    window: Duration::from_secs(120),
                },
                store,
                None,
                account,
                Arc::new(Online),
                &radio,
                &recorder,
                async move { cancel.notified().await },
                &|_| {},
            )
            .await
        }
    };
    let handle = tokio::spawn(run);
    timeout(
        STEP,
        wait_for(&fake, |c| {
            c.iter().any(|l| l.starts_with("RegisterAdvertisement"))
        }),
    )
    .await
    .unwrap();
    cancel.notify_one();
    let report = timeout(STEP, handle).await.unwrap().unwrap();
    assert_eq!(report.code, EXIT_FAILURE);
    assert!(report.stderr.contains("Interrupted"));
    wait_for(&fake, |c| {
        c.iter().any(|l| l.starts_with("UnregisterApplication"))
            && c.iter().any(|l| l.starts_with("UnregisterAdvertisement"))
    })
    .await;
    assert!(store.load_pairing().unwrap().is_none());
}
