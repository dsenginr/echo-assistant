// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6): linux/src/musegadget/ble_server.py.
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.

//! BlueZ GATT peripheral for Muse setup, over D-Bus with `zbus`.
//!
//! Registers one GATT application (the setup service with an RX and a TX
//! characteristic) and one LE advertisement with BlueZ, and turns what the
//! phone does into [`BleEvent`]s:
//!
//! | Characteristic | UUID | Flags | Use |
//! |---|---|---|---|
//! | service | `7fdd3d1c-38ea-46cf-8b46-314ecf5f240c` | primary | setup service |
//! | RX | `4d593029-28a2-4a6e-a1f0-3c2d5e8f9b01` | `write`, `write-without-response` | the phone writes commands |
//! | TX | `d75dc4ca-7b2b-4e9c-8f0a-1d2e3f4a5b6c` | `read`, `notify` | the device notifies responses |
//!
//! The advertisement is a peripheral advertisement with the BLE name as
//! `LocalName`, the service UUID, and manufacturer data `{0xFFFF: [flag]}`
//! where the flag is 1 when the device is already paired (informational, not
//! authenticated).
//!
//! # Use
//!
//! ```ignore
//! let conn = zbus::Connection::system().await?;
//! let (server, mut events) = GattServer::start(conn, "MuseGadgetA1B2C3", false).await?;
//! let transport = server.handle();          // impl BleTransport
//! // ... feed `events` to the setup controller ...
//! server.set_paired(true).await?;           // re-registers the advertisement
//! server.stop().await;                      // unregisters, restores the adapter
//! ```
//!
//! # BlueZ requirements
//!
//! `bluetoothd` running with an adapter that supports LE advertising and
//! GATT (`LEAdvertisingManager1` and `GattManager1`), `[GATT] ExchangeMTU = 256`
//! in `/etc/bluetooth/main.conf` (the Muse Android app writes `MTU - 3` byte
//! packets and fails above 512). Like the SDK, [`GattServer::start`] powers
//! the adapter on, sets its alias to the BLE name and turns pairing off; the
//! alias and the pairable flag are restored on stop.
//!
//! # Differences from the SDK
//!
//! * `zbus` on tokio instead of dbus-python on a GLib loop; the object tree is
//!   served by zbus's `ObjectManager`, with the same properties.
//! * The MTU is assumed to be 163 (full 160-byte packets) until a write
//!   reports one, as in the SDK; phones running the Muse app negotiate at
//!   least that. BlueZ reports `mtu` in the options of `WriteValue` and
//!   `ReadValue`.
//! * `send_packets` never blocks: it queues to a task that does the pacing.
//! * The paired flag can change while running ([`GattServer::set_paired`]);
//!   the SDK always advertises 0.
//! * Missing prerequisites are reported with what to check.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use futures_util::StreamExt;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, info, warn};
use zbus::fdo;
use zbus::message::Type as MessageType;
use zbus::names::InterfaceName;
use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};
use zbus::{Connection, MatchRule, MessageStream, interface};

use super::{BleEvent, BleTransport};

/// The setup service.
pub const SERVICE_UUID: &str = "7fdd3d1c-38ea-46cf-8b46-314ecf5f240c";
/// RX: the phone writes commands here.
pub const RX_UUID: &str = "4d593029-28a2-4a6e-a1f0-3c2d5e8f9b01";
/// TX: the device notifies responses here.
pub const TX_UUID: &str = "d75dc4ca-7b2b-4e9c-8f0a-1d2e3f4a5b6c";
/// Unassigned company id whose manufacturer data carries the paired flag.
pub const PAIRED_FLAG_COMPANY_ID: u16 = 0xFFFF;
/// D-Bus path of the GATT application.
pub const APP_PATH: &str = "/org/musegadget/app0";
/// D-Bus path of the LE advertisement.
pub const ADV_PATH: &str = "/org/musegadget/advertisement0";
/// Pause between notifications (SDK `CHUNK_STAGGER_S`).
pub const CHUNK_STAGGER: Duration = Duration::from_millis(50);
/// The ATT MTU assumed before a phone reports one: large enough for full
/// 160-byte packets (SDK `_ASSUMED_MTU = MAX_PACKET_BYTES + 3`).
pub const DEFAULT_MTU: u16 = 160 + 3;

const BLUEZ: &str = "org.bluez";
const ADAPTER_IFACE: &str = "org.bluez.Adapter1";
const GATT_MANAGER_IFACE: &str = "org.bluez.GattManager1";
const LE_ADV_MANAGER_IFACE: &str = "org.bluez.LEAdvertisingManager1";
pub(crate) const DEVICE_IFACE: &str = "org.bluez.Device1";
pub(crate) const GATT_CHRC_IFACE: &str = "org.bluez.GattCharacteristic1";

const SERVICE_PATH: &str = "/org/musegadget/app0/service0";
pub(crate) const RX_PATH: &str = "/org/musegadget/app0/service0/char0";
pub(crate) const TX_PATH: &str = "/org/musegadget/app0/service0/char1";

/// State shared between the D-Bus objects, the tasks and the handle.
struct Shared {
    mtu: AtomicU16,
    notifying: AtomicBool,
    paired: AtomicBool,
    /// The phone's Device1 path, learned from the first write.
    device: Mutex<Option<OwnedObjectPath>>,
    /// The last TX value (what a read returns).
    tx_value: Mutex<Vec<u8>>,
    events: mpsc::Sender<BleEvent>,
}

impl Shared {
    fn learn_options(&self, options: &HashMap<String, OwnedValue>) {
        if let Some(mtu) = options.get("mtu").and_then(|v| u16::try_from(v).ok())
            && self.mtu.swap(mtu, Ordering::SeqCst) != mtu
        {
            info!("ATT MTU {mtu}");
        }
        if let Some(dev) = options
            .get("device")
            .and_then(|v| <&ObjectPath>::try_from(&**v).ok())
        {
            *self.device.lock().unwrap() = Some(dev.to_owned().into());
        }
    }
}

// -- D-Bus objects ---------------------------------------------------------------------------

struct Service {
    characteristics: Vec<OwnedObjectPath>,
}

#[interface(name = "org.bluez.GattService1")]
impl Service {
    #[zbus(property, name = "UUID")]
    fn uuid(&self) -> String {
        SERVICE_UUID.to_string()
    }

    #[zbus(property)]
    fn primary(&self) -> bool {
        true
    }

    #[zbus(property)]
    fn characteristics(&self) -> Vec<OwnedObjectPath> {
        self.characteristics.clone()
    }
}

struct Characteristic {
    uuid: &'static str,
    flags: &'static [&'static str],
    is_tx: bool,
    shared: Arc<Shared>,
}

#[interface(name = "org.bluez.GattCharacteristic1")]
impl Characteristic {
    #[zbus(property)]
    fn service(&self) -> OwnedObjectPath {
        ObjectPath::from_static_str_unchecked(SERVICE_PATH).into()
    }

    #[zbus(property, name = "UUID")]
    fn uuid(&self) -> String {
        self.uuid.to_string()
    }

    #[zbus(property)]
    fn flags(&self) -> Vec<String> {
        self.flags.iter().map(|f| f.to_string()).collect()
    }

    #[zbus(property)]
    fn descriptors(&self) -> Vec<OwnedObjectPath> {
        Vec::new()
    }

    async fn read_value(&self, options: HashMap<String, OwnedValue>) -> Vec<u8> {
        self.shared.learn_options(&options);
        if self.is_tx {
            self.shared.tx_value.lock().unwrap().clone()
        } else {
            Vec::new()
        }
    }

    async fn write_value(
        &self,
        value: Vec<u8>,
        options: HashMap<String, OwnedValue>,
    ) -> fdo::Result<()> {
        self.shared.learn_options(&options);
        if self.is_tx {
            return Err(fdo::Error::NotSupported("TX is notify-only".into()));
        }
        self.shared
            .events
            .send(BleEvent::Write(value))
            .await
            .map_err(|_| fdo::Error::Failed("setup controller is gone".into()))
    }

    async fn start_notify(&self) {
        info!("client subscribed to {}", self.uuid);
        self.shared.notifying.store(true, Ordering::SeqCst);
    }

    async fn stop_notify(&self) {
        self.shared.notifying.store(false, Ordering::SeqCst);
    }
}

struct Advertisement {
    local_name: String,
    shared: Arc<Shared>,
}

#[interface(name = "org.bluez.LEAdvertisement1")]
impl Advertisement {
    #[zbus(property, name = "Type")]
    fn kind(&self) -> String {
        "peripheral".to_string()
    }

    #[zbus(property)]
    fn local_name(&self) -> String {
        self.local_name.clone()
    }

    #[zbus(property, name = "ServiceUUIDs")]
    fn service_uuids(&self) -> Vec<String> {
        vec![SERVICE_UUID.to_string()]
    }

    #[zbus(property)]
    fn manufacturer_data(&self) -> HashMap<u16, OwnedValue> {
        let flag = u8::from(self.shared.paired.load(Ordering::SeqCst));
        let value = Value::new(vec![flag])
            .try_into()
            .expect("byte array is a plain value");
        HashMap::from([(PAIRED_FLAG_COMPANY_ID, value)])
    }

    #[zbus(property)]
    fn includes(&self) -> Vec<String> {
        Vec::new()
    }

    fn release(&self) {
        info!("advertisement released by BlueZ");
    }
}

// -- Server ----------------------------------------------------------------------------------

struct Core {
    conn: Connection,
    adapter: OwnedObjectPath,
    shared: Arc<Shared>,
    /// Alias and Pairable as found, restored on stop.
    saved_adapter: Option<(String, bool)>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    stopped: AtomicBool,
    /// Serialises advertisement re-registration.
    adv_lock: tokio::sync::Mutex<()>,
}

/// A running GATT peripheral. Stop it with [`GattServer::stop`]; dropping it
/// tears down in the background when a tokio runtime is still running.
pub struct GattServer {
    core: Arc<Core>,
    handle: GattHandle,
}

/// The cloneable transport side of a [`GattServer`].
#[derive(Clone)]
pub struct GattHandle {
    shared: Arc<Shared>,
    queue: mpsc::UnboundedSender<Vec<Vec<u8>>>,
    conn: Connection,
}

impl BleTransport for GattHandle {
    fn send_packets(&self, packets: Vec<Vec<u8>>) {
        if self.queue.send(packets).is_err() {
            debug!("send_packets after the GATT server stopped");
        }
    }

    fn mtu(&self) -> u16 {
        self.shared.mtu.load(Ordering::SeqCst)
    }

    fn disconnect(&self, delay: Duration) {
        let shared = self.shared.clone();
        let conn = self.conn.clone();
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let path = shared.device.lock().unwrap().clone();
            let Some(path) = path else { return };
            if let Err(err) = conn
                .call_method(Some(BLUEZ), &path, Some(DEVICE_IFACE), "Disconnect", &())
                .await
            {
                warn!("disconnect failed: {err}");
            }
        });
    }
}

fn describe(err: zbus::Error, what: &str) -> anyhow::Error {
    let text = err.to_string();
    let hint = [
        (
            "ServiceUnknown",
            " (bluetoothd is not running or not on this bus: start it, e.g. `rc-service bluetooth start`)",
        ),
        (
            "NameHasNoOwner",
            " (bluetoothd is not running or not on this bus: start it, e.g. `rc-service bluetooth start`)",
        ),
        (
            "NotReady",
            " (the adapter is powered off: `bluetoothctl power on`)",
        ),
        (
            "NotSupported",
            " (the adapter or kernel has no LE advertising/GATT peripheral support)",
        ),
        (
            "AlreadyExists",
            " (an application or advertisement is already registered at this path: is another dotdot or Muse tool running?)",
        ),
    ]
    .into_iter()
    .find(|(needle, _)| text.contains(needle))
    .map_or("", |(_, hint)| hint);
    anyhow!("{what}: {text}{hint}")
}

impl GattServer {
    /// Register the GATT application and advertisement with BlueZ on `conn`
    /// (normally the system bus) and start serving.
    ///
    /// `ble_name` is the advertised local name and the adapter alias. The
    /// receiver yields every RX write and the phone's disconnect.
    pub async fn start(
        conn: Connection,
        ble_name: &str,
        paired: bool,
    ) -> Result<(GattServer, mpsc::Receiver<BleEvent>)> {
        let adapter = find_adapter(&conn).await?;
        let (events_tx, events_rx) = mpsc::channel(64);
        let shared = Arc::new(Shared {
            mtu: AtomicU16::new(DEFAULT_MTU),
            notifying: AtomicBool::new(false),
            paired: AtomicBool::new(paired),
            device: Mutex::new(None),
            tx_value: Mutex::new(Vec::new()),
            events: events_tx,
        });

        // Adapter state: power on, alias, not pairable (as the SDK).
        let saved = prepare_adapter(&conn, &adapter, ble_name).await?;

        let server = conn.object_server();
        let rx_path = OwnedObjectPath::try_from(RX_PATH)?;
        let tx_path = OwnedObjectPath::try_from(TX_PATH)?;
        let result: Result<()> = async {
            server
                .at(
                    SERVICE_PATH,
                    Service {
                        characteristics: vec![rx_path, tx_path],
                    },
                )
                .await?;
            server
                .at(
                    RX_PATH,
                    Characteristic {
                        uuid: RX_UUID,
                        flags: &["write", "write-without-response"],
                        is_tx: false,
                        shared: shared.clone(),
                    },
                )
                .await?;
            server
                .at(
                    TX_PATH,
                    Characteristic {
                        uuid: TX_UUID,
                        flags: &["read", "notify"],
                        is_tx: true,
                        shared: shared.clone(),
                    },
                )
                .await?;
            server.at(APP_PATH, fdo::ObjectManager).await?;
            server
                .at(
                    ADV_PATH,
                    Advertisement {
                        local_name: ble_name.to_string(),
                        shared: shared.clone(),
                    },
                )
                .await?;
            Ok(())
        }
        .await;
        if let Err(err) = result {
            restore_adapter(&conn, &adapter, &saved).await;
            return Err(err.context("could not export the GATT objects on the bus"));
        }

        let core = Arc::new(Core {
            conn: conn.clone(),
            adapter,
            shared: shared.clone(),
            saved_adapter: saved,
            tasks: Mutex::new(Vec::new()),
            stopped: AtomicBool::new(false),
            adv_lock: tokio::sync::Mutex::new(()),
        });

        // Watch for the phone leaving before anything can connect.
        let watcher = spawn_device_watcher(&conn, shared.clone()).await?;
        core.tasks.lock().unwrap().push(watcher);

        let (queue, queue_rx) = mpsc::unbounded_channel();
        core.tasks.lock().unwrap().push(tokio::spawn(notify_task(
            conn.clone(),
            shared.clone(),
            queue_rx,
        )));

        let handle = GattHandle {
            shared,
            queue,
            conn: conn.clone(),
        };
        let this = GattServer { core, handle };

        if let Err(err) = this.register().await {
            this.teardown().await;
            return Err(err);
        }
        info!("GATT service registered, advertising as {ble_name}");
        Ok((this, events_rx))
    }

    /// The transport the setup controller uses.
    pub fn handle(&self) -> GattHandle {
        self.handle.clone()
    }

    /// Change the paired flag in the advertisement (re-registers it).
    pub async fn set_paired(&self, paired: bool) -> Result<()> {
        let _guard = self.core.adv_lock.lock().await;
        if self.core.shared.paired.swap(paired, Ordering::SeqCst) == paired {
            return Ok(());
        }
        let adapter = &self.core.adapter;
        // Ignore a failed unregister: BlueZ may already have dropped it.
        let _ = self
            .core
            .conn
            .call_method(
                Some(BLUEZ),
                adapter,
                Some(LE_ADV_MANAGER_IFACE),
                "UnregisterAdvertisement",
                &(ObjectPath::from_static_str_unchecked(ADV_PATH),),
            )
            .await;
        register_advertisement(&self.core.conn, adapter).await
    }

    /// Unregister the advertisement and the application, restore the adapter
    /// and stop the tasks.
    pub async fn stop(self) {
        self.teardown().await;
    }

    async fn register(&self) -> Result<()> {
        let c = &self.core;
        let opts: HashMap<&str, Value<'_>> = HashMap::new();
        c.conn
            .call_method(
                Some(BLUEZ),
                &c.adapter,
                Some(GATT_MANAGER_IFACE),
                "RegisterApplication",
                &(ObjectPath::from_static_str_unchecked(APP_PATH), opts),
            )
            .await
            .map_err(|e| describe(e, "GATT registration failed"))?;
        let _guard = c.adv_lock.lock().await;
        register_advertisement(&c.conn, &c.adapter).await
    }

    async fn teardown(&self) {
        teardown(&self.core).await;
    }
}

impl Drop for GattServer {
    fn drop(&mut self) {
        if self.core.stopped.load(Ordering::SeqCst) {
            return;
        }
        let core = self.core.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move { teardown(&core).await });
        }
    }
}

async fn teardown(core: &Core) {
    if core.stopped.swap(true, Ordering::SeqCst) {
        return;
    }
    for task in core.tasks.lock().unwrap().drain(..) {
        task.abort();
    }
    let conn = &core.conn;
    for (iface, method, path) in [
        (LE_ADV_MANAGER_IFACE, "UnregisterAdvertisement", ADV_PATH),
        (GATT_MANAGER_IFACE, "UnregisterApplication", APP_PATH),
    ] {
        if let Err(err) = conn
            .call_method(
                Some(BLUEZ),
                &core.adapter,
                Some(iface),
                method,
                &(ObjectPath::from_static_str_unchecked(path),),
            )
            .await
        {
            debug!("{method}: {err}");
        }
    }
    let server = conn.object_server();
    let _ = server.remove::<Advertisement, _>(ADV_PATH).await;
    let _ = server.remove::<fdo::ObjectManager, _>(APP_PATH).await;
    let _ = server.remove::<Characteristic, _>(TX_PATH).await;
    let _ = server.remove::<Characteristic, _>(RX_PATH).await;
    let _ = server.remove::<Service, _>(SERVICE_PATH).await;
    restore_adapter(conn, &core.adapter, &core.saved_adapter).await;
}

async fn register_advertisement(conn: &Connection, adapter: &OwnedObjectPath) -> Result<()> {
    let opts: HashMap<&str, Value<'_>> = HashMap::new();
    conn.call_method(
        Some(BLUEZ),
        adapter,
        Some(LE_ADV_MANAGER_IFACE),
        "RegisterAdvertisement",
        &(ObjectPath::from_static_str_unchecked(ADV_PATH), opts),
    )
    .await
    .map_err(|e| describe(e, "advertising failed"))?;
    Ok(())
}

// -- Adapter ---------------------------------------------------------------------------------

async fn find_adapter(conn: &Connection) -> Result<OwnedObjectPath> {
    let om = fdo::ObjectManagerProxy::builder(conn)
        .destination(BLUEZ)?
        .path("/")?
        .build()
        .await?;
    let objects = om
        .get_managed_objects()
        .await
        .map_err(|e| describe(e.into(), "cannot list BlueZ objects"))?;
    let mut adapters: Vec<_> = objects
        .iter()
        .filter(|(_, ifaces)| ifaces.keys().any(|i| i.as_str() == ADAPTER_IFACE))
        .collect();
    adapters.sort_by(|a, b| a.0.cmp(b.0));
    if adapters.is_empty() {
        bail!(
            "no Bluetooth adapter found: check the controller is present (`hciconfig`/`btmgmt info`) and bluetoothd sees it"
        );
    }
    let supports = |ifaces: &HashMap<_, _>, name: &str| {
        ifaces
            .keys()
            .any(|i: &zbus::names::OwnedInterfaceName| i.as_str() == name)
    };
    for (path, ifaces) in &adapters {
        if supports(ifaces, GATT_MANAGER_IFACE) && supports(ifaces, LE_ADV_MANAGER_IFACE) {
            return Ok((*path).clone());
        }
    }
    let (path, ifaces) = adapters[0];
    let missing = if !supports(ifaces, LE_ADV_MANAGER_IFACE) {
        "LEAdvertisingManager1 (no LE advertising support; check the controller supports LE and bluetoothd runs with `--experimental` if required)"
    } else {
        "GattManager1"
    };
    bail!("adapter {path} lacks {missing}")
}

async fn prepare_adapter(
    conn: &Connection,
    adapter: &OwnedObjectPath,
    ble_name: &str,
) -> Result<Option<(String, bool)>> {
    let props = fdo::PropertiesProxy::builder(conn)
        .destination(BLUEZ)?
        .path(adapter)?
        .build()
        .await?;
    let iface = InterfaceName::try_from(ADAPTER_IFACE)?;
    let get = |name: &'static str| {
        let props = props.clone();
        let iface = iface.clone();
        async move { props.get(iface, name).await }
    };
    let alias: Option<String> = get("Alias")
        .await
        .ok()
        .and_then(|v| String::try_from(v).ok());
    let pairable: Option<bool> = get("Pairable")
        .await
        .ok()
        .and_then(|v| bool::try_from(v).ok());
    props
        .set(iface.clone(), "Powered", Value::from(true))
        .await
        .map_err(|e| {
            describe(
                e.into(),
                "cannot power on the Bluetooth adapter (check `rfkill list` and `bluetoothctl power on`)",
            )
        })?;
    // The phone reads the GAP name as well as the advertised one.
    props
        .set(iface.clone(), "Alias", Value::from(ble_name))
        .await
        .map_err(|e| describe(e.into(), "cannot set the adapter alias"))?;
    props
        .set(iface, "Pairable", Value::from(false))
        .await
        .map_err(|e| describe(e.into(), "cannot turn off adapter pairing"))?;
    Ok(alias.zip(pairable))
}

async fn restore_adapter(
    conn: &Connection,
    adapter: &OwnedObjectPath,
    saved: &Option<(String, bool)>,
) {
    let Some((alias, pairable)) = saved else {
        return;
    };
    let Ok(builder) = fdo::PropertiesProxy::builder(conn).destination(BLUEZ) else {
        return;
    };
    let Ok(builder) = builder.path(adapter) else {
        return;
    };
    let Ok(props) = builder.build().await else {
        return;
    };
    let Ok(iface) = InterfaceName::try_from(ADAPTER_IFACE) else {
        return;
    };
    if let Err(err) = props
        .set(iface.clone(), "Alias", Value::from(alias.as_str()))
        .await
    {
        warn!("could not restore adapter Alias: {err}");
    }
    if let Err(err) = props.set(iface, "Pairable", Value::from(*pairable)).await {
        warn!("could not restore adapter Pairable: {err}");
    }
}

// -- Tasks -----------------------------------------------------------------------------------

/// Turn `Device1.Connected = false` into [`BleEvent::Disconnected`].
async fn spawn_device_watcher(conn: &Connection, shared: Arc<Shared>) -> Result<JoinHandle<()>> {
    let rule = MatchRule::builder()
        .msg_type(MessageType::Signal)
        .interface("org.freedesktop.DBus.Properties")?
        .member("PropertiesChanged")?
        .arg(0, DEVICE_IFACE)?
        .build();
    let mut stream = MessageStream::for_match_rule(rule, conn, None)
        .await
        .context("cannot watch BlueZ device changes")?;
    Ok(tokio::spawn(async move {
        while let Some(Ok(msg)) = stream.next().await {
            let Some(path) = msg.header().path().map(|p| p.to_owned()) else {
                continue;
            };
            let Ok((_, changed, _)) = msg
                .body()
                .deserialize::<(String, HashMap<String, OwnedValue>, Vec<String>)>()
            else {
                continue;
            };
            let Some(connected) = changed
                .get("Connected")
                .and_then(|v| bool::try_from(v).ok())
            else {
                continue;
            };
            info!(
                "device {path} {}",
                if connected {
                    "connected"
                } else {
                    "disconnected"
                }
            );
            if connected {
                continue;
            }
            let ours = {
                let mut dev = shared.device.lock().unwrap();
                let ours = dev.as_ref().is_none_or(|d| d.as_ref() == path.as_ref());
                if ours {
                    *dev = None;
                    shared.mtu.store(DEFAULT_MTU, Ordering::SeqCst);
                    shared.notifying.store(false, Ordering::SeqCst);
                }
                ours
            };
            if ours && shared.events.send(BleEvent::Disconnected).await.is_err() {
                break;
            }
        }
    }))
}

/// Notify queued packets on TX, `CHUNK_STAGGER` apart.
async fn notify_task(
    conn: Connection,
    shared: Arc<Shared>,
    mut queue: mpsc::UnboundedReceiver<Vec<Vec<u8>>>,
) {
    let mut last: Option<Instant> = None;
    while let Some(batch) = queue.recv().await {
        for packet in batch {
            if let Some(at) = last {
                tokio::time::sleep_until(at + CHUNK_STAGGER).await;
            }
            last = Some(Instant::now());
            *shared.tx_value.lock().unwrap() = packet.clone();
            if !shared.notifying.load(Ordering::SeqCst) {
                debug!("dropping notification: no subscriber");
                continue;
            }
            let changed = HashMap::from([("Value", Value::new(packet))]);
            let emit = async {
                let emitter = zbus::object_server::SignalEmitter::new(&conn, TX_PATH)?;
                fdo::Properties::properties_changed(
                    &emitter,
                    InterfaceName::try_from(GATT_CHRC_IFACE)?,
                    changed,
                    std::borrow::Cow::Borrowed(&[]),
                )
                .await
            };
            if let Err(err) = emit.await {
                warn!("notify failed: {err}");
            }
        }
    }
}

// -- Tests -----------------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use tokio::time::timeout;

    const WAIT: Duration = Duration::from_secs(5);
    const ADAPTER_PATH: &str = "/org/bluez/hci0";
    pub(crate) const DEVICE_PATH: &str = "/org/bluez/hci0/dev_11_22_33_44_55_66";

    pub(crate) struct Bus {
        child: Child,
        pub(crate) address: String,
    }

    impl Drop for Bus {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    pub(crate) fn start_bus() -> Option<Bus> {
        let mut child = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mut line = String::new();
        BufReader::new(child.stdout.take()?)
            .read_line(&mut line)
            .ok()?;
        let address = line.trim().to_string();
        if address.is_empty() {
            let _ = child.kill();
            return None;
        }
        Some(Bus { child, address })
    }

    pub(crate) async fn connect(bus: &Bus) -> Connection {
        zbus::connection::Builder::address(bus.address.as_str())
            .unwrap()
            .build()
            .await
            .unwrap()
    }

    /// Everything the fake BlueZ saw.
    #[derive(Default)]
    pub(crate) struct Seen {
        pub(crate) calls: Vec<String>,
        pub(crate) alias: String,
        pub(crate) pairable: bool,
        pub(crate) powered: bool,
        pub(crate) adv_props: Vec<HashMap<String, OwnedValue>>,
    }

    #[derive(Clone)]
    pub(crate) struct Fake {
        pub(crate) seen: Arc<Mutex<Seen>>,
        pub(crate) notify: Arc<tokio::sync::Notify>,
        pub(crate) fail_adv: bool,
    }

    struct FakeAdapter(Fake);

    #[interface(name = "org.bluez.Adapter1")]
    impl FakeAdapter {
        #[zbus(property)]
        fn powered(&self) -> bool {
            self.0.seen.lock().unwrap().powered
        }
        #[zbus(property)]
        fn set_powered(&self, v: bool) {
            self.0.seen.lock().unwrap().powered = v;
        }
        #[zbus(property)]
        fn alias(&self) -> String {
            self.0.seen.lock().unwrap().alias.clone()
        }
        #[zbus(property)]
        fn set_alias(&self, v: String) {
            self.0.seen.lock().unwrap().alias = v;
        }
        #[zbus(property)]
        fn pairable(&self) -> bool {
            self.0.seen.lock().unwrap().pairable
        }
        #[zbus(property)]
        fn set_pairable(&self, v: bool) {
            self.0.seen.lock().unwrap().pairable = v;
        }
    }

    struct FakeGattManager(Fake);

    #[interface(name = "org.bluez.GattManager1")]
    impl FakeGattManager {
        async fn register_application(
            &self,
            app: ObjectPath<'_>,
            _options: HashMap<String, OwnedValue>,
            #[zbus(header)] hdr: zbus::message::Header<'_>,
            #[zbus(connection)] conn: &Connection,
        ) -> fdo::Result<()> {
            // Like BlueZ: read the application's objects back.
            let sender = hdr.sender().unwrap().to_owned();
            let objs = fdo::ObjectManagerProxy::builder(conn)
                .destination(sender)?
                .path(app.to_owned())?
                .build()
                .await?
                .get_managed_objects()
                .await?;
            let mut seen = self.0.seen.lock().unwrap();
            seen.calls.push(format!("RegisterApplication {app}"));
            seen.calls.push(format!("managed {}", dump_managed(&objs)));
            drop(seen);
            self.0.notify.notify_waiters();
            Ok(())
        }
        fn unregister_application(&self, app: ObjectPath<'_>) {
            self.0
                .seen
                .lock()
                .unwrap()
                .calls
                .push(format!("UnregisterApplication {app}"));
            self.0.notify.notify_waiters();
        }
    }

    fn dump_managed(objs: &fdo::ManagedObjects) -> String {
        let mut lines = Vec::new();
        for (path, ifaces) in objs {
            for (iface, props) in ifaces {
                let mut kv: Vec<String> = props.iter().map(|(k, v)| format!("{k}={v:?}")).collect();
                kv.sort();
                lines.push(format!("{path} {iface} {}", kv.join(",")));
            }
        }
        lines.sort();
        lines.join("\n")
    }

    struct FakeAdvManager(Fake);

    #[interface(name = "org.bluez.LEAdvertisingManager1")]
    impl FakeAdvManager {
        async fn register_advertisement(
            &self,
            adv: ObjectPath<'_>,
            _options: HashMap<String, OwnedValue>,
            #[zbus(header)] hdr: zbus::message::Header<'_>,
            #[zbus(connection)] conn: &Connection,
        ) -> fdo::Result<()> {
            if self.0.fail_adv {
                return Err(fdo::Error::NotSupported("no advertising".into()));
            }
            let sender = hdr.sender().unwrap().to_owned();
            let props = fdo::PropertiesProxy::builder(conn)
                .destination(sender)?
                .path(adv.to_owned())?
                .build()
                .await?
                .get_all(InterfaceName::try_from("org.bluez.LEAdvertisement1").unwrap())
                .await?;
            let mut seen = self.0.seen.lock().unwrap();
            seen.calls.push(format!("RegisterAdvertisement {adv}"));
            seen.adv_props.push(props);
            drop(seen);
            self.0.notify.notify_waiters();
            Ok(())
        }
        fn unregister_advertisement(&self, adv: ObjectPath<'_>) {
            self.0
                .seen
                .lock()
                .unwrap()
                .calls
                .push(format!("UnregisterAdvertisement {adv}"));
            self.0.notify.notify_waiters();
        }
    }

    struct FakeDevice(Fake);

    #[interface(name = "org.bluez.Device1")]
    impl FakeDevice {
        fn disconnect(&self) {
            self.0.seen.lock().unwrap().calls.push("Disconnect".into());
            self.0.notify.notify_waiters();
        }
        #[zbus(property)]
        fn connected(&self) -> bool {
            true
        }
    }

    struct Harness {
        _bus: Bus,
        fake_conn: Connection,
        conn: Connection,
        fake: Fake,
        server: GattServer,
        events: mpsc::Receiver<BleEvent>,
    }

    async fn setup(name: &str, paired: bool) -> Option<Harness> {
        let Some(bus) = start_bus() else {
            eprintln!("skipping: dbus-daemon is not available");
            return None;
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
        let conn = connect(&bus).await;
        let (server, events) = GattServer::start(conn.clone(), name, paired).await.unwrap();
        Some(Harness {
            _bus: bus,
            fake_conn,
            conn,
            fake,
            server,
            events,
        })
    }

    pub(crate) async fn serve_fake(conn: &Connection, fake: &Fake) {
        let s = conn.object_server();
        s.at("/", fdo::ObjectManager).await.unwrap();
        s.at(ADAPTER_PATH, FakeAdapter(fake.clone())).await.unwrap();
        s.at(ADAPTER_PATH, FakeGattManager(fake.clone()))
            .await
            .unwrap();
        s.at(ADAPTER_PATH, FakeAdvManager(fake.clone()))
            .await
            .unwrap();
        s.at(DEVICE_PATH, FakeDevice(fake.clone())).await.unwrap();
        conn.request_name(BLUEZ).await.unwrap();
    }

    /// Wait until `pred` holds over the fake's calls.
    async fn wait_calls(fake: &Fake, pred: impl Fn(&[String]) -> bool) {
        timeout(WAIT, async {
            loop {
                let notified = fake.notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if pred(&fake.seen.lock().unwrap().calls) {
                    return;
                }
                notified.await;
            }
        })
        .await
        .expect("timed out waiting for the fake BlueZ");
    }

    async fn phone_call<B>(h: &Harness, path: &str, method: &str, body: &B)
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
    {
        h.fake_conn
            .call_method(
                Some(h.conn.unique_name().unwrap().to_owned()),
                path,
                Some(GATT_CHRC_IFACE),
                method,
                body,
            )
            .await
            .unwrap();
    }

    pub(crate) fn options(mtu: Option<u16>, device: bool) -> HashMap<&'static str, Value<'static>> {
        let mut o = HashMap::new();
        if let Some(m) = mtu {
            o.insert("mtu", Value::from(m));
        }
        if device {
            o.insert(
                "device",
                Value::from(ObjectPath::from_static_str_unchecked(DEVICE_PATH)),
            );
        }
        o
    }

    async fn set_connected(h: &Harness, connected: bool) {
        let emitter = zbus::object_server::SignalEmitter::new(&h.fake_conn, DEVICE_PATH).unwrap();
        fdo::Properties::properties_changed(
            &emitter,
            InterfaceName::try_from(DEVICE_IFACE).unwrap(),
            HashMap::from([("Connected", Value::from(connected))]),
            std::borrow::Cow::Borrowed(&[]),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn registers_app_matching_the_sdk_layout() {
        let Some(h) = setup("MuseGadgetA1B2C3", false).await else {
            return;
        };
        {
            let seen = h.fake.seen.lock().unwrap();
            assert_eq!(
                seen.calls[..2],
                [
                    format!("RegisterApplication {APP_PATH}"),
                    seen.calls[1].clone()
                ]
            );
            let managed = seen.calls[1].strip_prefix("managed ").unwrap();
            for expect in [
                format!("{SERVICE_PATH} org.bluez.GattService1"),
                format!("{RX_PATH} org.bluez.GattCharacteristic1"),
                format!("{TX_PATH} org.bluez.GattCharacteristic1"),
                format!("Str(\"{SERVICE_UUID}\")"),
                format!("Str(\"{RX_UUID}\")"),
                format!("Str(\"{TX_UUID}\")"),
                "Bool(true)".to_string(),
                "\"write\"".to_string(),
                "\"write-without-response\"".to_string(),
                "\"read\"".to_string(),
                "\"notify\"".to_string(),
            ] {
                assert!(managed.contains(expect.as_str()), "{expect} in\n{managed}");
            }
            assert!(managed.contains(&format!(
                "Service=OwnedValue(ObjectPath(ObjectPath(\"{SERVICE_PATH}\")))"
            )));
            // Adapter set up like the SDK, advertisement registered.
            assert!(seen.powered);
            assert_eq!(seen.alias, "MuseGadgetA1B2C3");
            assert!(!seen.pairable);
            assert_eq!(seen.calls[2], format!("RegisterAdvertisement {ADV_PATH}"));
            let adv = &seen.adv_props[0];
            assert_eq!(String::try_from(adv["Type"].clone()).unwrap(), "peripheral");
            assert_eq!(
                String::try_from(adv["LocalName"].clone()).unwrap(),
                "MuseGadgetA1B2C3"
            );
            assert_eq!(
                Vec::<String>::try_from(adv["ServiceUUIDs"].clone()).unwrap(),
                [SERVICE_UUID]
            );
            let md = HashMap::<u16, OwnedValue>::try_from(adv["ManufacturerData"].clone()).unwrap();
            assert_eq!(Vec::<u8>::try_from(md[&0xFFFF].clone()).unwrap(), [0]);
            assert!(
                Vec::<String>::try_from(adv["Includes"].clone())
                    .unwrap()
                    .is_empty()
            );
        }
        h.server.stop().await;
    }

    #[tokio::test]
    async fn writes_arrive_as_events_and_mtu_is_extracted() {
        let Some(mut h) = setup("MuseGadgetA1B2C3", false).await else {
            return;
        };
        let handle = h.server.handle();
        assert_eq!(handle.mtu(), DEFAULT_MTU);
        phone_call(
            &h,
            RX_PATH,
            "WriteValue",
            &(vec![1u8, 2, 3], options(Some(247), true)),
        )
        .await;
        assert_eq!(
            timeout(WAIT, h.events.recv()).await.unwrap(),
            Some(BleEvent::Write(vec![1, 2, 3]))
        );
        assert_eq!(handle.mtu(), 247);
        // A write without an mtu keeps the last one.
        phone_call(
            &h,
            RX_PATH,
            "WriteValue",
            &(vec![9u8], options(None, false)),
        )
        .await;
        assert_eq!(
            timeout(WAIT, h.events.recv()).await.unwrap(),
            Some(BleEvent::Write(vec![9]))
        );
        assert_eq!(handle.mtu(), 247);
        h.server.stop().await;
    }

    #[tokio::test]
    async fn notifications_are_staggered_and_in_order() {
        let Some(h) = setup("MuseGadgetA1B2C3", false).await else {
            return;
        };
        let rule = MatchRule::builder()
            .msg_type(MessageType::Signal)
            .path(TX_PATH)
            .unwrap()
            .interface("org.freedesktop.DBus.Properties")
            .unwrap()
            .member("PropertiesChanged")
            .unwrap()
            .build();
        let mut stream = MessageStream::for_match_rule(rule, &h.fake_conn, None)
            .await
            .unwrap();
        let handle = h.server.handle();
        // Not subscribed yet: dropped, but readable.
        handle.send_packets(vec![vec![0xAA]]);
        phone_call(&h, TX_PATH, "StartNotify", &()).await;
        handle.send_packets(vec![vec![1], vec![2], vec![3]]);
        let mut got = Vec::new();
        let mut times = Vec::new();
        while got.len() < 3 {
            let msg = timeout(WAIT, stream.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let (iface, changed, _): (String, HashMap<String, OwnedValue>, Vec<String>) =
                msg.body().deserialize().unwrap();
            assert_eq!(iface, GATT_CHRC_IFACE);
            got.push(Vec::<u8>::try_from(changed["Value"].clone()).unwrap());
            times.push(Instant::now());
        }
        assert_eq!(got, [vec![1], vec![2], vec![3]]);
        // Allow some slack for bus delivery jitter around the 50 ms stagger.
        for pair in times.windows(2) {
            assert!(pair[1] - pair[0] >= Duration::from_millis(30));
        }
        // A read returns the last value.
        let reply = h
            .fake_conn
            .call_method(
                Some(h.conn.unique_name().unwrap().to_owned()),
                TX_PATH,
                Some(GATT_CHRC_IFACE),
                "ReadValue",
                &(options(None, false),),
            )
            .await
            .unwrap();
        let v: Vec<u8> = reply.body().deserialize().unwrap();
        assert_eq!(v, [3]);
        // Stop notify silences TX.
        phone_call(&h, TX_PATH, "StopNotify", &()).await;
        handle.send_packets(vec![vec![4]]);
        assert!(
            timeout(Duration::from_millis(300), stream.next())
                .await
                .is_err()
        );
        h.server.stop().await;
    }

    #[tokio::test]
    async fn device_disconnect_becomes_event_and_resets_mtu() {
        let Some(mut h) = setup("MuseGadgetA1B2C3", false).await else {
            return;
        };
        let handle = h.server.handle();
        phone_call(
            &h,
            RX_PATH,
            "WriteValue",
            &(vec![7u8], options(Some(185), true)),
        )
        .await;
        assert_eq!(
            timeout(WAIT, h.events.recv()).await.unwrap(),
            Some(BleEvent::Write(vec![7]))
        );
        // A different device leaving is not ours.
        let other =
            zbus::object_server::SignalEmitter::new(&h.fake_conn, "/org/bluez/hci0/dev_other")
                .unwrap();
        fdo::Properties::properties_changed(
            &other,
            InterfaceName::try_from(DEVICE_IFACE).unwrap(),
            HashMap::from([("Connected", Value::from(false))]),
            std::borrow::Cow::Borrowed(&[]),
        )
        .await
        .unwrap();
        // Connected=true is ignored.
        set_connected(&h, true).await;
        set_connected(&h, false).await;
        assert_eq!(
            timeout(WAIT, h.events.recv()).await.unwrap(),
            Some(BleEvent::Disconnected)
        );
        assert_eq!(handle.mtu(), DEFAULT_MTU);
        assert!(
            timeout(Duration::from_millis(200), h.events.recv())
                .await
                .is_err(),
            "exactly one Disconnected"
        );
        h.server.stop().await;
    }

    #[tokio::test]
    async fn disconnect_calls_device_disconnect_after_the_delay() {
        let Some(h) = setup("MuseGadgetA1B2C3", false).await else {
            return;
        };
        let handle = h.server.handle();
        // Unknown device yet: nothing to disconnect.
        handle.disconnect(Duration::from_millis(10));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !h.fake
                .seen
                .lock()
                .unwrap()
                .calls
                .contains(&"Disconnect".to_string())
        );
        phone_call(
            &h,
            RX_PATH,
            "WriteValue",
            &(vec![1u8], options(Some(100), true)),
        )
        .await;
        let t0 = Instant::now();
        handle.disconnect(Duration::from_millis(150));
        assert!(
            !h.fake
                .seen
                .lock()
                .unwrap()
                .calls
                .contains(&"Disconnect".to_string())
        );
        wait_calls(&h.fake, |c| c.contains(&"Disconnect".to_string())).await;
        assert!(t0.elapsed() >= Duration::from_millis(150));
        h.server.stop().await;
    }

    #[tokio::test]
    async fn set_paired_reregisters_the_advertisement() {
        let Some(h) = setup("MuseGadgetA1B2C3", false).await else {
            return;
        };
        h.server.set_paired(true).await.unwrap();
        h.server.set_paired(true).await.unwrap(); // no change, no re-register
        {
            let seen = h.fake.seen.lock().unwrap();
            let calls: Vec<_> = seen.calls[3..].to_vec();
            assert_eq!(
                calls,
                [
                    format!("UnregisterAdvertisement {ADV_PATH}"),
                    format!("RegisterAdvertisement {ADV_PATH}")
                ]
            );
            let md =
                HashMap::<u16, OwnedValue>::try_from(seen.adv_props[1]["ManufacturerData"].clone())
                    .unwrap();
            assert_eq!(Vec::<u8>::try_from(md[&0xFFFF].clone()).unwrap(), [1]);
        }
        h.server.stop().await;
    }

    #[tokio::test]
    async fn stop_unregisters_and_restores_the_adapter() {
        let Some(h) = setup("MuseGadgetA1B2C3", true).await else {
            return;
        };
        let fake = h.fake.clone();
        {
            let seen = fake.seen.lock().unwrap();
            let md =
                HashMap::<u16, OwnedValue>::try_from(seen.adv_props[0]["ManufacturerData"].clone())
                    .unwrap();
            assert_eq!(Vec::<u8>::try_from(md[&0xFFFF].clone()).unwrap(), [1]);
        }
        let conn = h.conn.clone();
        h.server.stop().await;
        {
            let seen = fake.seen.lock().unwrap();
            let tail: Vec<_> = seen.calls[seen.calls.len() - 2..].to_vec();
            assert_eq!(
                tail,
                [
                    format!("UnregisterAdvertisement {ADV_PATH}"),
                    format!("UnregisterApplication {APP_PATH}")
                ]
            );
            assert_eq!(seen.alias, "orig-alias");
            assert!(seen.pairable);
        }
        // Objects are gone from our side.
        let s = conn.object_server();
        assert!(s.interface::<_, Advertisement>(ADV_PATH).await.is_err());
        assert!(s.interface::<_, Characteristic>(TX_PATH).await.is_err());
    }

    #[tokio::test]
    async fn drop_tears_down_in_the_background() {
        let Some(h) = setup("MuseGadgetA1B2C3", false).await else {
            return;
        };
        let fake = h.fake.clone();
        let Harness { server, .. } = h;
        drop(server);
        wait_calls(&fake, |c| {
            c.contains(&format!("UnregisterApplication {APP_PATH}"))
        })
        .await;
    }

    #[tokio::test]
    async fn missing_bluez_and_missing_advertising_are_explained() {
        let Some(bus) = start_bus() else {
            eprintln!("skipping: dbus-daemon is not available");
            return;
        };
        // No org.bluez on the bus at all.
        let conn = connect(&bus).await;
        let err = GattServer::start(conn, "MuseGadgetA1B2C3", false)
            .await
            .err()
            .expect("must fail")
            .to_string();
        assert!(err.contains("bluetoothd"), "{err}");

        // An adapter whose advertising registration is refused.
        let fake_conn = connect(&bus).await;
        let fake = Fake {
            seen: Arc::new(Mutex::new(Seen::default())),
            notify: Arc::new(tokio::sync::Notify::new()),
            fail_adv: true,
        };
        serve_fake(&fake_conn, &fake).await;
        let conn = connect(&bus).await;
        let err = GattServer::start(conn, "MuseGadgetA1B2C3", false)
            .await
            .err()
            .expect("must fail")
            .to_string();
        assert!(err.contains("advertising failed"), "{err}");
        assert!(err.contains("LE advertising"), "{err}");
        // The failed start cleaned up after itself.
        wait_calls(&fake, |c| {
            c.contains(&format!("UnregisterApplication {APP_PATH}"))
        })
        .await;
    }
}
