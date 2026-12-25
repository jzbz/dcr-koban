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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use redb::{BackendError, StorageBackend};

/// Hard upper bound on [`MemoryStorageBackend`] buffer size (256 MiB) so
/// untrusted `.redb` backup images cannot trigger a WASM linear-memory OOM abort.
pub const MAX_MEMORY_STORAGE_BYTES: usize = 256 * 1024 * 1024;

/// When enabled, `OpfsSyncBackend::sync_data` defers OS `FileSystemSyncAccessHandle.flush()`
/// calls during bulk header catch-up and performs one durable flush when disabled.
static BULK_SYNC_DEFER_FLUSH: AtomicBool = AtomicBool::new(false);

/// Toggles deferred OPFS `flush()` mode for bulk SPV catch-up.
///
/// Passing `false` immediately flushes any dirty OPFS handles so all committed
/// `redb` pages are persisted durably to disk.
///
/// # Errors
/// Returns an error if flushing a dirty OPFS handle fails.
pub fn set_bulk_sync_mode(enabled: bool) -> Result<(), String> {
    BULK_SYNC_DEFER_FLUSH.store(enabled, Ordering::Relaxed);
    #[cfg(target_arch = "wasm32")]
    if !enabled {
        opfs::flush_dirty_opfs_handles()?;
    }
    Ok(())
}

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

    /// Creates an in-memory storage backend pre-populated with `bytes`, rejecting
    /// images larger than [`MAX_MEMORY_STORAGE_BYTES`].
    ///
    /// # Errors
    /// Returns an error if `bytes.len() > MAX_MEMORY_STORAGE_BYTES`.
    pub fn from_bytes_checked(bytes: Vec<u8>) -> Result<Self, String> {
        if bytes.len() > MAX_MEMORY_STORAGE_BYTES {
            return Err(format!(
                "wallet image exceeds {} MiB memory safety limit",
                MAX_MEMORY_STORAGE_BYTES / (1024 * 1024)
            ));
        }
        Ok(Self::from_bytes(bytes))
    }

    /// Returns a cloned snapshot of the current `.redb` byte image.
    #[must_use]
    pub fn snapshot_bytes(&self) -> Vec<u8> {
        self.buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Borrows the current `.redb` byte image under the internal mutex without
    /// cloning it into an intermediate `Vec<u8>`.
    pub fn with_bytes<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        let g = self
            .buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&g)
    }

    /// Consumes this handle and returns the underlying byte image without cloning
    /// when this is the sole remaining reference, falling back to cloning otherwise.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        match Arc::try_unwrap(self.buf) {
            Ok(mutex) => mutex
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            Err(arc) => arc
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        }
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
        let new_len = usize::try_from(len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "length overflow"))?;
        if new_len > MAX_MEMORY_STORAGE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "memory storage size exceeds 256 MiB safety limit",
            )
            .into());
        }
        let mut g = self
            .buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.resize(new_len, 0);
        Ok(())
    }

    fn sync_data(&self) -> Result<(), BackendError> {
        Ok(())
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        let start = usize::try_from(offset)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "offset overflow"))?;
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "write range overflow"))?;
        if end > MAX_MEMORY_STORAGE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "memory storage write exceeds 256 MiB safety limit",
            )
            .into());
        }
        let mut g = self
            .buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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
    use std::collections::{BTreeMap, BTreeSet};
    use std::io;
    use std::sync::atomic::{AtomicU32, Ordering};

    use js_sys::{Function, Object, Reflect, Uint8Array};
    use redb::{BackendError, StorageBackend};
    use wasm_bindgen::{JsCast, JsValue};

    use super::BULK_SYNC_DEFER_FLUSH;

    /// Maximum exact integer representable in IEEE-754 `f64` (`Number.MAX_SAFE_INTEGER`).
    const MAX_SAFE_JS_INTEGER: u64 = (1u64 << 53) - 1;

    static NEXT_HANDLE_ID: AtomicU32 = AtomicU32::new(1);

    struct CachedOpfsHandle {
        handle: JsValue,
        read_fn: Option<Function>,
        write_fn: Option<Function>,
        flush_fn: Option<Function>,
        get_size_fn: Option<Function>,
        truncate_fn: Option<Function>,
        close_fn: Option<Function>,
        opts_obj: Object,
        at_key: JsValue,
        scratch: Option<Uint8Array>,
        scratch_len: u32,
    }

    impl CachedOpfsHandle {
        fn new(handle: JsValue) -> Self {
            let lookup = |name: &str| {
                Reflect::get(&handle, &JsValue::from_str(name))
                    .ok()
                    .and_then(|v| v.dyn_into::<Function>().ok())
            };
            Self {
                read_fn: lookup("read"),
                write_fn: lookup("write"),
                flush_fn: lookup("flush"),
                get_size_fn: lookup("getSize"),
                truncate_fn: lookup("truncate"),
                close_fn: lookup("close"),
                handle,
                opts_obj: Object::new(),
                at_key: JsValue::from_str("at"),
                scratch: None,
                scratch_len: 0,
            }
        }

        fn ensure_scratch(&mut self, len: u32) -> Uint8Array {
            if self.scratch.is_none() || self.scratch_len < len {
                let alloc_len = len.max(4096);
                self.scratch = Some(Uint8Array::new_with_length(alloc_len));
                self.scratch_len = alloc_len;
            }
            let buf = self.scratch.as_ref().expect("scratch initialized");
            if self.scratch_len == len {
                buf.clone()
            } else {
                buf.subarray(0, len)
            }
        }

        fn set_at(&self, offset: u64) -> Result<(), io::Error> {
            let offset_f64 = checked_u64_to_f64(offset, "offset")?;
            Reflect::set(&self.opts_obj, &self.at_key, &JsValue::from_f64(offset_f64))
                .map_err(|e| js_err("options", e))?;
            Ok(())
        }

        fn flush(&mut self) -> Result<(), io::Error> {
            let flush_fn = resolve_method(&self.handle, &mut self.flush_fn, "flush")?;
            flush_fn
                .call0(&self.handle)
                .map_err(|e| js_err("flush", e))?;
            Ok(())
        }
    }

    thread_local! {
        static OPFS_HANDLES: RefCell<BTreeMap<u32, CachedOpfsHandle>> = const { RefCell::new(BTreeMap::new()) };
        static OPFS_CLAIMED_HANDLES: RefCell<BTreeSet<u32>> = const { RefCell::new(BTreeSet::new()) };
        static DIRTY_OPFS_HANDLES: RefCell<BTreeSet<u32>> = const { RefCell::new(BTreeSet::new()) };
    }

    fn resolve_method(
        handle: &JsValue,
        slot: &mut Option<Function>,
        name: &str,
    ) -> Result<Function, io::Error> {
        if let Some(func) = slot {
            return Ok(func.clone());
        }
        let func = Reflect::get(handle, &JsValue::from_str(name))
            .map_err(|e| js_err(&format!("{name} lookup"), e))?
            .dyn_into::<Function>()
            .map_err(|e| js_err(&format!("{name} not a function"), e))?;
        *slot = Some(func.clone());
        Ok(func)
    }

    fn checked_u64_to_f64(value: u64, context: &str) -> Result<f64, io::Error> {
        if value > MAX_SAFE_JS_INTEGER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("OPFS {context} {value} exceeds JS safe integer bound"),
            ));
        }
        Ok(value as f64)
    }

    fn checked_f64_to_u64(value: f64, context: &str) -> Result<u64, io::Error> {
        if !value.is_finite()
            || value < 0.0
            || value > MAX_SAFE_JS_INTEGER as f64
            || value.fract() != 0.0
        {
            return Err(io::Error::other(format!(
                "OPFS {context} returned out-of-range numeric value {value}"
            )));
        }
        Ok(value as u64)
    }

    /// Flushes every OPFS handle that skipped `flush()` during bulk sync mode.
    ///
    /// Dirty IDs are removed only after each handle's `flush()` succeeds so an
    /// error never discards pending unflushed handle IDs.
    pub fn flush_dirty_opfs_handles() -> Result<(), String> {
        let dirty: Vec<u32> = DIRTY_OPFS_HANDLES.with(|set| set.borrow().iter().copied().collect());
        for id in dirty {
            let res = OPFS_HANDLES.with(|map| {
                let mut borrow = map.borrow_mut();
                match borrow.get_mut(&id) {
                    Some(entry) => entry.flush(),
                    None => Ok(()),
                }
            });
            res.map_err(|e| e.to_string())?;
            DIRTY_OPFS_HANDLES.with(|set| {
                set.borrow_mut().remove(&id);
            });
        }
        Ok(())
    }

    /// Registers a JS `FileSystemSyncAccessHandle` in the worker-local handle table
    /// and returns its unique non-zero numeric handle ID.
    pub fn register_opfs_handle(handle: JsValue) -> u32 {
        let entry = CachedOpfsHandle::new(handle);
        OPFS_HANDLES.with(|map| {
            let mut borrow = map.borrow_mut();
            let id = loop {
                let candidate = NEXT_HANDLE_ID.fetch_add(1, Ordering::Relaxed);
                if candidate != 0 && !borrow.contains_key(&candidate) {
                    break candidate;
                }
            };
            borrow.insert(id, entry);
            id
        })
    }

    /// Flushes (if dirty), closes (via JS `close()` if available), and unregisters
    /// a previously registered OPFS `FileSystemSyncAccessHandle`.
    ///
    /// # Errors
    /// Returns an error if a deferred flush failed before closing the handle.
    pub fn close_opfs_handle(id: u32) -> Result<(), String> {
        OPFS_CLAIMED_HANDLES.with(|set| {
            set.borrow_mut().remove(&id);
        });
        let was_dirty = DIRTY_OPFS_HANDLES.with(|set| set.borrow_mut().remove(&id));
        let removed = OPFS_HANDLES.with(|map| map.borrow_mut().remove(&id));
        let Some(mut entry) = removed else {
            return Ok(());
        };
        let flush_err = if was_dirty {
            entry.flush().err().map(|e| e.to_string())
        } else {
            None
        };
        if let Some(close_fn) = entry.close_fn.as_ref() {
            let _ = close_fn.call0(&entry.handle);
        } else if let Ok(close_fn) = Reflect::get(&entry.handle, &JsValue::from_str("close"))
            && let Ok(func) = close_fn.dyn_into::<Function>()
        {
            let _ = func.call0(&entry.handle);
        }
        match flush_err {
            Some(err) => Err(err),
            None => Ok(()),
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

    fn with_handle_mut<T>(
        id: u32,
        f: impl FnOnce(&mut CachedOpfsHandle) -> Result<T, io::Error>,
    ) -> Result<T, io::Error> {
        OPFS_HANDLES.with(|map| {
            let mut borrow = map.borrow_mut();
            let entry = borrow
                .get_mut(&id)
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "OPFS handle closed"))?;
            f(entry)
        })
    }

    /// Zero-`unsafe` `redb::StorageBackend` backed by an OPFS `FileSystemSyncAccessHandle`
    /// inside a dedicated Web Worker.
    #[derive(Debug)]
    pub struct OpfsSyncBackend {
        handle_id: u32,
    }

    impl OpfsSyncBackend {
        /// Claims exclusive ownership of a registered OPFS handle ID returned by
        /// [`register_opfs_handle`].
        ///
        /// # Errors
        /// Returns an error if `handle_id` is unknown or already owned by another backend.
        pub fn try_new(handle_id: u32) -> Result<Self, String> {
            let exists = OPFS_HANDLES.with(|map| map.borrow().contains_key(&handle_id));
            if !exists {
                return Err(format!("unknown or closed OPFS handle {handle_id}"));
            }
            let inserted = OPFS_CLAIMED_HANDLES.with(|set| set.borrow_mut().insert(handle_id));
            if !inserted {
                return Err(format!("OPFS handle {handle_id} is already in use"));
            }
            Ok(Self { handle_id })
        }
    }

    impl Drop for OpfsSyncBackend {
        fn drop(&mut self) {
            let _ = close_opfs_handle(self.handle_id);
        }
    }

    impl StorageBackend for OpfsSyncBackend {
        fn len(&self) -> Result<u64, BackendError> {
            Ok(with_handle_mut(self.handle_id, |entry| {
                let get_size = resolve_method(&entry.handle, &mut entry.get_size_fn, "getSize")?;
                let val = get_size
                    .call0(&entry.handle)
                    .map_err(|e| js_err("getSize", e))?;
                let size = val
                    .as_f64()
                    .ok_or_else(|| io::Error::other("OPFS getSize returned non-number"))?;
                checked_f64_to_u64(size, "getSize")
            })?)
        }

        fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
            if out.is_empty() {
                return Ok(());
            }
            let len_u32 = u32::try_from(out.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "OPFS read too large"))?;
            Ok(with_handle_mut(self.handle_id, |entry| {
                let read_fn = resolve_method(&entry.handle, &mut entry.read_fn, "read")?;
                let js_buf = entry.ensure_scratch(len_u32);
                entry.set_at(offset)?;
                let n_val = read_fn
                    .call2(&entry.handle, &js_buf, &entry.opts_obj)
                    .map_err(|e| js_err("read", e))?;
                let n_f64 = n_val
                    .as_f64()
                    .ok_or_else(|| io::Error::other("OPFS read returned non-number"))?;
                let n = checked_f64_to_u64(n_f64, "read")? as usize;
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
            let len_f64 = checked_u64_to_f64(len, "truncate length")?;
            Ok(with_handle_mut(self.handle_id, |entry| {
                let truncate_fn =
                    resolve_method(&entry.handle, &mut entry.truncate_fn, "truncate")?;
                truncate_fn
                    .call1(&entry.handle, &JsValue::from_f64(len_f64))
                    .map_err(|e| js_err("truncate", e))?;
                Ok(())
            })?)
        }

        fn sync_data(&self) -> Result<(), BackendError> {
            if BULK_SYNC_DEFER_FLUSH.load(Ordering::Relaxed) {
                DIRTY_OPFS_HANDLES.with(|set| {
                    set.borrow_mut().insert(self.handle_id);
                });
                return Ok(());
            }
            with_handle_mut(self.handle_id, CachedOpfsHandle::flush)?;
            DIRTY_OPFS_HANDLES.with(|set| {
                set.borrow_mut().remove(&self.handle_id);
            });
            Ok(())
        }

        fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
            if data.is_empty() {
                return Ok(());
            }
            let len_u32 = u32::try_from(data.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "OPFS write too large"))?;
            Ok(with_handle_mut(self.handle_id, |entry| {
                let write_fn = resolve_method(&entry.handle, &mut entry.write_fn, "write")?;
                let js_buf = entry.ensure_scratch(len_u32);
                js_buf.copy_from(data);
                entry.set_at(offset)?;
                let n_val = write_fn
                    .call2(&entry.handle, &js_buf, &entry.opts_obj)
                    .map_err(|e| js_err("write", e))?;
                let n_f64 = n_val
                    .as_f64()
                    .ok_or_else(|| io::Error::other("OPFS write returned non-number"))?;
                let n = checked_f64_to_u64(n_f64, "write")? as usize;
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
