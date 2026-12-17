// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! `redb::StorageBackend` implementations for WebAssembly:
//! - [`MemoryStorageBackend`]: portable in-memory byte vector backend used for
//!   native tests, IndexedDB snapshot fallback, and verified live `.redb`
//!   backup export/import.
//! - [`OpfsSyncBackend`] (`wasm32`): zero-`unsafe` random-access file backend
//!   delegating directly to a browser Web Worker `FileSystemSyncAccessHandle`
//!   stored in a thread-local handle table.

use std::io;
use std::sync::{Arc, Mutex};

use redb::{BackendError, StorageBackend};

/// In-memory `redb::StorageBackend` backed by a shared byte buffer so callers
/// can snapshot raw `.redb` bytes for verified live backup downloads or
/// IndexedDB fallback persistence.
#[derive(Debug, Clone, Default)]
pub struct MemoryStorageBackend {
    buf: Arc<Mutex<Vec<u8>>>,
}

impl MemoryStorageBackend {
    /// Creates an empty in-memory storage backend.
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Creates an in-memory storage backend pre-populated with `bytes`.
    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self {
            buf: Arc::new(Mutex::new(bytes)),
        }
    }

    /// Returns a cloned snapshot of the current `.redb` byte image.
    #[must_use]
    pub fn snapshot_bytes(&self) -> Vec<u8> {
        self.buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl StorageBackend for MemoryStorageBackend {
    fn len(&self) -> Result<u64, BackendError> {
        let g = self
            .buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(g.len() as u64)
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        let g = self
            .buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let start = usize::try_from(offset)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "offset overflow"))?;
        let end = start
            .checked_add(out.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read range overflow"))?;
        if end > g.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "read past end of memory storage",
            )
            .into());
        }
        out.copy_from_slice(&g[start..end]);
        Ok(())
    }

    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        let mut g = self
            .buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let new_len = usize::try_from(len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "length overflow"))?;
        g.resize(new_len, 0);
        Ok(())
    }

    fn sync_data(&self) -> Result<(), BackendError> {
        Ok(())
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        let mut g = self
            .buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let start = usize::try_from(offset)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "offset overflow"))?;
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "write range overflow"))?;
        if end > g.len() {
            g.resize(end, 0);
        }
        g[start..end].copy_from_slice(data);
        Ok(())
    }
}

#[cfg(target_arch = "wasm32")]
mod opfs {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::io;
    use std::sync::atomic::{AtomicU32, Ordering};

    use js_sys::{Function, Object, Reflect, Uint8Array};
    use redb::{BackendError, StorageBackend};
    use wasm_bindgen::{JsCast, JsValue};

    static NEXT_HANDLE_ID: AtomicU32 = AtomicU32::new(1);

    thread_local! {
        static OPFS_HANDLES: RefCell<BTreeMap<u32, JsValue>> = const { RefCell::new(BTreeMap::new()) };
    }

    /// Registers a JS `FileSystemSyncAccessHandle` in the worker-local handle table
    /// and returns its numeric handle ID.
    pub fn register_opfs_handle(handle: JsValue) -> u32 {
        let id = NEXT_HANDLE_ID.fetch_add(1, Ordering::Relaxed);
        OPFS_HANDLES.with(|map| {
            map.borrow_mut().insert(id, handle);
        });
        id
    }

    /// Closes (via JS `close()` if available) and unregisters a previously registered
    /// OPFS `FileSystemSyncAccessHandle`.
    pub fn close_opfs_handle(id: u32) {
        let removed = OPFS_HANDLES.with(|map| map.borrow_mut().remove(&id));
        if let Some(handle) = removed
            && let Ok(close_fn) = Reflect::get(&handle, &JsValue::from_str("close"))
            && let Ok(func) = close_fn.dyn_into::<Function>()
        {
            let _ = func.call0(&handle);
        }
    }

    fn js_err(context: &str, err: JsValue) -> io::Error {
        let detail = err
            .as_string()
            .or_else(|| {
                Reflect::get(&err, &JsValue::from_str("message"))
                    .ok()
                    .and_then(|v| v.as_string())
            })
            .unwrap_or_else(|| format!("{err:?}"));
        io::Error::other(format!("OPFS {context} failed: {detail}"))
    }

    fn with_handle<T>(
        id: u32,
        f: impl FnOnce(&JsValue) -> Result<T, io::Error>,
    ) -> Result<T, io::Error> {
        OPFS_HANDLES.with(|map| {
            let borrow = map.borrow();
            let handle = borrow
                .get(&id)
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "OPFS handle closed"))?;
            f(handle)
        })
    }

    fn at_opts(offset: u64) -> Result<Object, io::Error> {
        let obj = Object::new();
        Reflect::set(&obj, &JsValue::from_str("at"), &JsValue::from_f64(offset as f64))
            .map_err(|e| js_err("options", e))?;
        Ok(obj)
    }

    /// Zero-`unsafe` `redb::StorageBackend` backed by an OPFS `FileSystemSyncAccessHandle`
    /// inside a dedicated Web Worker.
    #[derive(Debug)]
    pub struct OpfsSyncBackend {
        handle_id: u32,
    }

    impl OpfsSyncBackend {
        /// Creates a backend referring to a handle ID returned by [`register_opfs_handle`].
        #[must_use]
        pub const fn new(handle_id: u32) -> Self {
            Self { handle_id }
        }
    }

    impl Drop for OpfsSyncBackend {
        fn drop(&mut self) {
            close_opfs_handle(self.handle_id);
        }
    }

    impl StorageBackend for OpfsSyncBackend {
        fn len(&self) -> Result<u64, BackendError> {
            Ok(with_handle(self.handle_id, |handle| {
                let get_size = Reflect::get(handle, &JsValue::from_str("getSize"))
                    .map_err(|e| js_err("getSize lookup", e))?
                    .dyn_into::<Function>()
                    .map_err(|e| js_err("getSize not a function", e))?;
                let val = get_size
                    .call0(handle)
                    .map_err(|e| js_err("getSize", e))?;
                let size = val
                    .as_f64()
                    .ok_or_else(|| io::Error::other("OPFS getSize returned non-number"))?;
                if size < 0.0 {
                    return Err(io::Error::other("OPFS getSize returned negative size"));
                }
                Ok(size as u64)
            })?)
        }

        fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
            if out.is_empty() {
                return Ok(());
            }
            Ok(with_handle(self.handle_id, |handle| {
                let read_fn = Reflect::get(handle, &JsValue::from_str("read"))
                    .map_err(|e| js_err("read lookup", e))?
                    .dyn_into::<Function>()
                    .map_err(|e| js_err("read not a function", e))?;
                let js_buf = Uint8Array::new_with_length(out.len() as u32);
                let opts = at_opts(offset)?;
                let n = read_fn
                    .call2(handle, &js_buf, &opts)
                    .map_err(|e| js_err("read", e))?
                    .as_f64()
                    .unwrap_or(0.0) as usize;
                if n < out.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("OPFS short read: got {n} of {} bytes", out.len()),
                    ));
                }
                js_buf.copy_to(out);
                Ok(())
            })?)
        }

        fn set_len(&self, len: u64) -> Result<(), BackendError> {
            Ok(with_handle(self.handle_id, |handle| {
                let truncate_fn = Reflect::get(handle, &JsValue::from_str("truncate"))
                    .map_err(|e| js_err("truncate lookup", e))?
                    .dyn_into::<Function>()
                    .map_err(|e| js_err("truncate not a function", e))?;
                truncate_fn
                    .call1(handle, &JsValue::from_f64(len as f64))
                    .map_err(|e| js_err("truncate", e))?;
                Ok(())
            })?)
        }

        fn sync_data(&self) -> Result<(), BackendError> {
            Ok(with_handle(self.handle_id, |handle| {
                let flush_fn = Reflect::get(handle, &JsValue::from_str("flush"))
                    .map_err(|e| js_err("flush lookup", e))?
                    .dyn_into::<Function>()
                    .map_err(|e| js_err("flush not a function", e))?;
                flush_fn.call0(handle).map_err(|e| js_err("flush", e))?;
                Ok(())
            })?)
        }

        fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
            if data.is_empty() {
                return Ok(());
            }
            Ok(with_handle(self.handle_id, |handle| {
                let write_fn = Reflect::get(handle, &JsValue::from_str("write"))
                    .map_err(|e| js_err("write lookup", e))?
                    .dyn_into::<Function>()
                    .map_err(|e| js_err("write not a function", e))?;
                let js_buf = Uint8Array::new_with_length(data.len() as u32);
                js_buf.copy_from(data);
                let opts = at_opts(offset)?;
                let n = write_fn
                    .call2(handle, &js_buf, &opts)
                    .map_err(|e| js_err("write", e))?
                    .as_f64()
                    .unwrap_or(0.0) as usize;
                if n < data.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        format!("OPFS short write: wrote {n} of {} bytes", data.len()),
                    ));
                }
                Ok(())
            })?)
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub use opfs::{OpfsSyncBackend, close_opfs_handle, register_opfs_handle};
