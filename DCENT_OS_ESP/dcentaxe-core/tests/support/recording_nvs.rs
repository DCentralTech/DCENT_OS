extern crate self as esp_idf_svc;
pub use dcentaxe_core::config;
#[path = "../../../dcentaxe/src/nvs_config.rs"]
mod actual;
#[path = "../../../dcentaxe/src/b7_axeos_pools.rs"]
mod axeos_pools;
#[path = "../../../dcentaxe/src/boot_recovery.rs"]
mod boot_recovery;
#[path = "../../../dcentaxe/src/mining_admission.rs"]
mod mining_admission;
#[path = "../../../dcentaxe/src/ota_signature.rs"]
mod ota_signature;
pub mod sys {
    pub unsafe fn esp_restart() -> ! {
        panic!("recording NVS initialization failure")
    }
}
pub mod nvs {
    use std::{cell::RefCell, collections::BTreeMap, marker::PhantomData, rc::Rc};
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub(crate) enum Value {
        Blob(Vec<u8>),
        Text(String),
        U8(u8),
        U16(u16),
        I32(i32),
    }
    #[derive(Default)]
    struct Storage {
        cells: BTreeMap<(String, String), Value>,
        fault: Option<(&'static str, &'static str)>,
    }
    #[derive(Clone, Default)]
    pub struct EspDefaultNvsPartition(Rc<RefCell<Storage>>);
    pub struct NvsDefault;
    pub struct EspNvs<T> {
        part: EspDefaultNvsPartition,
        namespace: String,
        kind: PhantomData<T>,
    }
    type Status<T> = Result<T, &'static str>;
    impl EspDefaultNvsPartition {
        pub(crate) fn inject(&self, op: &'static str, key: &'static str) {
            self.0.borrow_mut().fault = Some((op, key));
        }
    }
    impl<T> EspNvs<T> {
        pub fn new(part: EspDefaultNvsPartition, namespace: &str, _: bool) -> Status<Self> {
            Ok(Self {
                part,
                namespace: namespace.to_owned(),
                kind: PhantomData,
            })
        }
        fn take_fault(&self, op: &str, key: &str) -> bool {
            let mut mem = self.part.0.borrow_mut();
            if mem.fault == Some((op, key)) {
                mem.fault = None;
                true
            } else {
                false
            }
        }
        fn read_only(&self, key: &str) -> bool {
            self.part.0.borrow().fault == Some(("read_only", key))
        }
        pub(crate) fn read(&self, key: &str) -> Status<Option<Value>> {
            if self.take_fault("read", key) {
                return Err("read failed");
            }
            Ok(self
                .part
                .0
                .borrow()
                .cells
                .get(&(self.namespace.clone(), key.to_owned()))
                .cloned())
        }
        pub(crate) fn put(&self, key: &str, value: Value) -> Status<()> {
            if self.read_only(key) || self.take_fault("write", key) {
                return Err("write interrupted");
            }
            self.part
                .0
                .borrow_mut()
                .cells
                .insert((self.namespace.clone(), key.to_owned()), value);
            Ok(())
        }
        pub fn remove(&self, key: &str) -> Status<bool> {
            if self.read_only(key) {
                return Err("partition is read-only");
            }
            if self.take_fault("drop_remove", key) {
                return Ok(true);
            }
            if self.take_fault("remove", key) {
                return Err("remove interrupted");
            }
            Ok(self
                .part
                .0
                .borrow_mut()
                .cells
                .remove(&(self.namespace.clone(), key.to_owned()))
                .is_some())
        }
        pub fn set_u8(&self, k: &str, v: u8) -> Status<()> {
            self.put(k, Value::U8(v))
        }
        pub fn get_u8(&self, k: &str) -> Status<Option<u8>> {
            match self.read(k)? {
                None => Ok(None),
                Some(Value::U8(v)) => Ok(Some(v)),
                _ => Err("expected u8"),
            }
        }
        pub fn get_u16(&self, k: &str) -> Status<Option<u16>> {
            match self.read(k)? {
                None => Ok(None),
                Some(Value::U16(v)) => Ok(Some(v)),
                _ => Err("expected u16"),
            }
        }
        pub fn get_i32(&self, k: &str) -> Status<Option<i32>> {
            match self.read(k)? {
                None => Ok(None),
                Some(Value::I32(v)) => Ok(Some(v)),
                _ => Err("expected i32"),
            }
        }
        pub fn set_str(&self, k: &str, v: &str) -> Status<()> {
            if self.take_fault("drop_write", k) {
                return Ok(());
            }
            self.put(k, Value::Text(v.into()))
        }
        pub fn str_len(&self, k: &str) -> Status<Option<usize>> {
            match self.read(k)? {
                None => Ok(None),
                Some(Value::Text(v)) => Ok(Some(v.len() + 1)),
                _ => Err("expected string"),
            }
        }
        pub fn get_str<'a>(&self, k: &str, buf: &'a mut [u8]) -> Status<Option<&'a str>> {
            match self.read(k)? {
                None => Ok(None),
                Some(Value::Text(v)) if v.len() < buf.len() => {
                    buf[..v.len()].copy_from_slice(v.as_bytes());
                    buf[v.len()] = 0;
                    Ok(Some(std::str::from_utf8(&buf[..v.len()]).unwrap()))
                }
                _ => Err("wrong type or size"),
            }
        }
        pub fn set_blob(&self, k: &str, v: &[u8]) -> Status<()> {
            if self.take_fault("truncate", k) {
                self.put(k, Value::Blob(v[..v.len() / 2].into()))
            } else {
                self.put(k, Value::Blob(v.into()))
            }
        }
        pub fn get_blob<'a>(&self, k: &str, buf: &'a mut [u8]) -> Status<Option<&'a [u8]>> {
            match self.read(k)? {
                None => Ok(None),
                Some(Value::Blob(v)) if v.len() <= buf.len() => {
                    buf[..v.len()].copy_from_slice(&v);
                    Ok(Some(&buf[..v.len()]))
                }
                _ => Err("wrong type or size"),
            }
        }
    }
}


use nvs::{EspDefaultNvsPartition, EspNvs, NvsDefault, Value};
fn indexed() -> (EspDefaultNvsPartition, EspNvs<NvsDefault>) {
    let partition = EspDefaultNvsPartition::default();
    let source = EspNvs::new(partition.clone(), "main", true).unwrap();
    for (key, value) in [
        ("wifissid", "fixture"),
        ("boardversion", "205"),
        ("devicemodel", "Ultra"),
        ("asicmodel", "BM1366"),
        ("stratumurl", "stale.invalid"),
        ("stratumuser", "old.worker"),
    ] {
        source.set_str(key, value).unwrap();
    }
    source.put("prim_idx", Value::U16(7)).unwrap();
    source.put("sec_idx", Value::U16(1)).unwrap();
    for (key, host, worker) in [
        ("pool_8", "selected.invalid", "owner.primary"),
        ("pool_2", "fallback.invalid", "owner.backup"),
    ] {
        source
            .set_str(
                key,
                &serde_json::json!({"stratumURL":host,"stratumPort":3333,"stratumUser":worker})
                    .to_string(),
            )
            .unwrap();
    }
    (partition, source)
}

