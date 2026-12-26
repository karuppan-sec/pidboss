//! A thin layer over Event Tracing for Windows (ETW): start a real-time
//! session, switch providers on, and decode the events that arrive.

use std::collections::HashMap;
use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr::{null, null_mut};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
use windows_sys::Win32::System::Diagnostics::Etw::*;
use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};

fn check(code: u32) -> io::Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// The properties structure must be followed by room for the session name.
#[repr(C)]
struct Properties {
    head: EVENT_TRACE_PROPERTIES,
    name: [u16; 256],
}

impl Properties {
    fn new() -> Box<Properties> {
        // SAFETY: plain data, for which all zeroes is a valid value.
        let mut p: Box<Properties> = Box::new(unsafe { zeroed() });
        p.head.Wnode.BufferSize = size_of::<Properties>() as u32;
        p.head.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p.head.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        p
    }
}

/// A running trace session. Stops when dropped.
pub struct Session {
    name: Vec<u16>,
    handle: CONTROLTRACE_HANDLE,
}

impl Session {
    /// Starts a session, replacing one that a crashed run left behind.
    /// `kernel_flags` selects classic kernel events (`EVENT_TRACE_FLAG_*`).
    pub fn start(name: &str, kernel_flags: u32) -> io::Result<Session> {
        let name = wide(name);
        control(&name, EVENT_TRACE_CONTROL_STOP).ok();

        let mut p = Properties::new();
        p.head.Wnode.ClientContext = 1; // high-resolution clock
        p.head.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
        p.head.EnableFlags = kernel_flags;
        // Room for bursts such as a software build: up to 64 MB.
        p.head.BufferSize = 256;
        p.head.MinimumBuffers = 32;
        p.head.MaximumBuffers = 256;
        p.head.FlushTimer = 1;
        let mut handle = CONTROLTRACE_HANDLE { Value: 0 };
        // SAFETY: `name` is null-terminated and `p` is laid out as required.
        check(unsafe { StartTraceW(&mut handle, name.as_ptr(), &mut p.head) })?;
        Ok(Session { name, handle })
    }

    /// Switches a provider on. With `ids`, Windows drops all other events
    /// before they reach us, which matters for the busiest providers.
    pub fn enable(&self, provider: &GUID, keywords: u64, ids: &[u16]) -> io::Result<()> {
        // EVENT_FILTER_EVENT_ID: include flag, reserved byte, count, then IDs.
        let mut filter = vec![1u16, ids.len() as u16];
        filter.extend_from_slice(ids);
        let mut descriptor = EVENT_FILTER_DESCRIPTOR {
            Ptr: filter.as_ptr() as u64,
            Size: (filter.len() * 2) as u32,
            Type: EVENT_FILTER_TYPE_EVENT_ID,
        };
        // SAFETY: plain data; the pointers outlive the call.
        let mut parameters: ENABLE_TRACE_PARAMETERS = unsafe { zeroed() };
        parameters.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
        if !ids.is_empty() {
            parameters.EnableFilterDesc = &mut descriptor;
            parameters.FilterDescCount = 1;
        }
        const INFORMATION: u8 = 4;
        check(unsafe {
            EnableTraceEx2(
                self.handle,
                provider,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                INFORMATION,
                keywords,
                0,
                0,
                &parameters,
            )
        })
    }

    /// Events dropped so far because we could not keep up.
    pub fn lost(&self) -> u64 {
        control(&self.name, EVENT_TRACE_CONTROL_QUERY)
            .map_or(0, |p| p.head.EventsLost as u64 + p.head.RealTimeBuffersLost as u64)
    }

    /// Delivers events to `each` until the session stops. Blocks.
    pub fn listen(name: &str, mut each: impl FnMut(&Record)) -> io::Result<()> {
        let mut name = wide(name);
        let mut listener = Listener { each: &mut each, clock: Clock::now() };
        // SAFETY: plain data, for which all zeroes is a valid value.
        let mut log: EVENT_TRACE_LOGFILEW = unsafe { zeroed() };
        log.LoggerName = name.as_mut_ptr();
        log.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME
            | PROCESS_TRACE_MODE_EVENT_RECORD
            | PROCESS_TRACE_MODE_RAW_TIMESTAMP;
        log.Anonymous2.EventRecordCallback = Some(on_event);
        log.Context = &mut listener as *mut Listener as *mut c_void;
        // SAFETY: `log`, `name` and `listener` outlive ProcessTrace, which only
        // returns once no more callbacks will run.
        unsafe {
            let handle = OpenTraceW(&mut log);
            if handle.Value == u64::MAX {
                return Err(io::Error::last_os_error());
            }
            let code = ProcessTrace(&handle, 1, null(), null());
            CloseTrace(handle);
            check(code)
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        control(&self.name, EVENT_TRACE_CONTROL_STOP).ok();
    }
}

fn control(name: &[u16], code: EVENT_TRACE_CONTROL) -> io::Result<Box<Properties>> {
    let mut p = Properties::new();
    let by_name = CONTROLTRACE_HANDLE { Value: 0 };
    // SAFETY: `name` is null-terminated and `p` is laid out as required.
    check(unsafe { ControlTraceW(by_name, name.as_ptr(), &mut p.head, code) })?;
    Ok(p)
}

unsafe extern "system" fn on_event(raw: *mut EVENT_RECORD) {
    // SAFETY: Windows passes a valid record, whose context is the listener
    // that `listen` keeps alive. A panic must not unwind into Windows.
    let (raw, listener) = unsafe {
        let raw = &*raw;
        (raw, &mut *(raw.UserContext as *mut Listener))
    };
    let record = Record { raw, ts: listener.clock.time_of(raw.EventHeader.TimeStamp) };
    if catch_unwind(AssertUnwindSafe(|| (listener.each)(&record))).is_err() {
        std::process::abort();
    }
}

struct Listener<'a> {
    each: &'a mut dyn FnMut(&Record),
    clock: Clock,
}

/// Turns the counter in events into the time. Windows can do that, too, but
/// it looks at its clock only once, when the session starts. Whenever the clock
/// is corrected later, its answers are off by that much, for as long as we run.
struct Clock {
    count: i64,
    ms: i64,
    per_second: i64,
}

impl Clock {
    fn now() -> Clock {
        let (mut count, mut per_second) = (0, 0);
        // SAFETY: plain data out. Neither call can fail since Windows XP.
        unsafe {
            QueryPerformanceFrequency(&mut per_second);
            QueryPerformanceCounter(&mut count);
        }
        let ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64);
        Clock { count, ms, per_second: per_second.max(1) }
    }

    /// Events arrive about a second late, so this looks at the clock about once
    /// a second.
    fn time_of(&mut self, count: i64) -> u64 {
        if count > self.count {
            *self = Clock::now();
        }
        let ahead = i128::from(count - self.count) * 1_000 / i128::from(self.per_second);
        (self.ms + ahead as i64).max(0) as u64
    }
}

/// One event as Windows delivered it.
pub struct Record<'a> {
    raw: &'a EVENT_RECORD,
    ts: u64,
}

impl<'a> Record<'a> {
    pub fn provider(&self) -> u128 {
        guid_u128(&self.raw.EventHeader.ProviderId)
    }

    pub fn id(&self) -> u16 {
        self.raw.EventHeader.EventDescriptor.Id
    }

    pub fn opcode(&self) -> u8 {
        self.raw.EventHeader.EventDescriptor.Opcode
    }

    /// The process that was running when the event was logged.
    pub fn pid(&self) -> u32 {
        self.raw.EventHeader.ProcessId
    }

    pub fn ts(&self) -> u64 {
        self.ts
    }

    fn data(&self) -> &'a [u8] {
        if self.raw.UserData.is_null() {
            return &[];
        }
        // SAFETY: Windows gives the address and length of the event's data,
        // valid for the duration of the callback that `'a` is bound to.
        unsafe {
            std::slice::from_raw_parts(
                self.raw.UserData as *const u8,
                self.raw.UserDataLength as usize,
            )
        }
    }

    fn pointer_size(&self) -> usize {
        if self.raw.EventHeader.Flags as u32 & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 { 4 } else { 8 }
    }
}

pub const fn guid_u128(g: &GUID) -> u128 {
    (g.data1 as u128) << 96
        | (g.data2 as u128) << 80
        | (g.data3 as u128) << 64
        | u64::from_be_bytes(g.data4) as u128
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Length {
    /// Follows from the type, or from the data itself.
    Natural,
    Fixed(usize),
    /// Given by an earlier field.
    Field(usize),
}

#[derive(Debug, Clone)]
pub struct Property {
    pub name: String,
    pub kind: i32,
    pub length: Length,
}

/// The fields of one kind of event, in order.
pub type Schema = Vec<Property>;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Value<'a> {
    Number(u64),
    Wide(&'a [u8]),
    Ansi(&'a [u8]),
    Sid(&'a [u8]),
    Bytes(&'a [u8]),
}

/// A decoded event. Text is converted only when asked for, because most
/// events are discarded after a look at one or two fields.
pub struct Fields<'a> {
    schema: Rc<Schema>,
    values: Vec<Value<'a>>,
}

impl<'a> Fields<'a> {
    pub fn new(schema: Rc<Schema>, values: Vec<Value<'a>>) -> Self {
        Fields { schema, values }
    }

    pub fn get(&self, name: &str) -> Option<Value<'a>> {
        let i = self.schema.iter().position(|p| p.name == name)?;
        self.values.get(i).copied()
    }

    pub fn number(&self, name: &str) -> Option<u64> {
        match self.get(name)? {
            Value::Number(n) => Some(n),
            _ => None,
        }
    }

    /// Text as raw UTF-16, to keep or compare without converting it.
    pub fn wide(&self, name: &str) -> Option<&'a [u8]> {
        match self.get(name)? {
            Value::Wide(b) => Some(b),
            _ => None,
        }
    }

    pub fn text(&self, name: &str) -> Option<String> {
        match self.get(name)? {
            Value::Wide(b) => Some(utf16(b)),
            Value::Ansi(b) => Some(String::from_utf8_lossy(b).into_owned()),
            _ => None,
        }
    }

    pub fn bytes(&self, name: &str) -> Option<&'a [u8]> {
        match self.get(name)? {
            Value::Bytes(b) | Value::Sid(b) => Some(b),
            _ => None,
        }
    }
}

pub fn utf16(bytes: &[u8]) -> String {
    let units = bytes.as_chunks().0.iter().map(|c| u16::from_le_bytes(*c));
    char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)).collect()
}

/// Splits raw event data into values. Stops early if the data is shorter than
/// the schema promises, keeping what was read.
pub fn decode<'a>(schema: &Schema, mut data: &'a [u8], pointer_size: usize) -> Vec<Value<'a>> {
    let mut out: Vec<Value> = Vec::with_capacity(schema.len());
    for property in schema {
        let length = match property.length {
            Length::Natural => None,
            Length::Fixed(n) => Some(n),
            Length::Field(i) => match out.get(i) {
                Some(Value::Number(n)) => Some(*n as usize),
                _ => break,
            },
        };
        let Some((value, used)) = read(property.kind, length, data, pointer_size) else {
            break;
        };
        out.push(value);
        data = &data[used.min(data.len())..];
    }
    out
}

fn read(
    kind: i32,
    length: Option<usize>,
    data: &[u8],
    pointer_size: usize,
) -> Option<(Value<'_>, usize)> {
    let number = |n: usize| {
        let mut buf = [0; 8];
        buf[..n].copy_from_slice(data.get(..n)?);
        Some((Value::Number(u64::from_le_bytes(buf)), n))
    };
    match kind {
        TDH_INTYPE_INT8 | TDH_INTYPE_UINT8 | TDH_INTYPE_ANSICHAR => number(1),
        TDH_INTYPE_INT16 | TDH_INTYPE_UINT16 | TDH_INTYPE_UNICODECHAR => number(2),
        TDH_INTYPE_INT32 | TDH_INTYPE_UINT32 | TDH_INTYPE_HEXINT32 | TDH_INTYPE_BOOLEAN
        | TDH_INTYPE_FLOAT => number(4),
        TDH_INTYPE_INT64 | TDH_INTYPE_UINT64 | TDH_INTYPE_HEXINT64 | TDH_INTYPE_FILETIME
        | TDH_INTYPE_DOUBLE => number(8),
        TDH_INTYPE_POINTER | TDH_INTYPE_SIZET => number(pointer_size),
        TDH_INTYPE_GUID | TDH_INTYPE_SYSTEMTIME => Some((Value::Bytes(data.get(..16)?), 16)),
        TDH_INTYPE_BINARY => {
            let n = length?;
            Some((Value::Bytes(data.get(..n)?), n))
        }
        TDH_INTYPE_UNICODESTRING => {
            if let Some(n) = length {
                let raw = data.get(..n * 2)?;
                return Some((Value::Wide(raw), n * 2));
            }
            // The last string may lack its terminator.
            let end = data.as_chunks::<2>().0.iter().position(|c| *c == [0, 0]);
            let n = end.map_or(data.len() & !1, |i| i * 2);
            Some((Value::Wide(&data[..n]), n + 2))
        }
        TDH_INTYPE_ANSISTRING => {
            if let Some(n) = length {
                return Some((Value::Ansi(data.get(..n)?), n));
            }
            let n = data.iter().position(|b| *b == 0).unwrap_or(data.len());
            Some((Value::Ansi(&data[..n]), n + 1))
        }
        TDH_INTYPE_SID => {
            let n = sid_length(data)?;
            Some((Value::Sid(&data[..n]), n))
        }
        TDH_INTYPE_WBEMSID => {
            // A TOKEN_USER structure (two pointers) and then the SID, or just
            // four zero bytes when there is none.
            if data.get(..4)? == [0; 4] {
                return Some((Value::Sid(&[]), 4));
            }
            let head = pointer_size * 2;
            let n = sid_length(data.get(head..)?)?;
            Some((Value::Sid(&data[head..head + n]), head + n))
        }
        _ => None,
    }
}

fn sid_length(data: &[u8]) -> Option<usize> {
    let n = 8 + 4 * *data.get(1)? as usize;
    (data.len() >= n).then_some(n)
}

/// Formats a binary SID as `S-1-...`.
pub fn sid_text(sid: &[u8]) -> Option<String> {
    let n = sid_length(sid)?;
    let authority = sid[2..8].iter().fold(0u64, |a, b| a << 8 | *b as u64);
    let mut out = format!("S-{}-{authority}", sid[0]);
    for part in sid[8..n].as_chunks().0 {
        out.push_str(&format!("-{}", u32::from_le_bytes(*part)));
    }
    Some(out)
}

type EventKind = (u128, u16, u8, u8);

/// Looks up each kind of event once and remembers its layout.
#[derive(Default)]
pub struct Decoder {
    schemas: HashMap<EventKind, Option<Rc<Schema>>>,
}

impl Decoder {
    pub fn fields<'a>(&mut self, record: &Record<'a>) -> Option<Fields<'a>> {
        let d = &record.raw.EventHeader.EventDescriptor;
        let kind = (record.provider(), d.Id, d.Version, d.Opcode);
        let schema = self
            .schemas
            .entry(kind)
            .or_insert_with(|| record_schema(record.raw).ok().map(Rc::new))
            .clone()?;
        let values = decode(&schema, record.data(), record.pointer_size());
        Some(Fields::new(schema, values))
    }
}

fn record_schema(raw: &EVENT_RECORD) -> io::Result<Schema> {
    // SAFETY: `raw` is a valid record and the buffer is sized by the caller.
    schema_from(|buf, size| unsafe { TdhGetEventInformation(raw, 0, null(), buf, size) })
}

/// The layout a provider's manifest declares. Needs no running trace.
#[cfg(test)]
pub fn manifest_schema(provider: &GUID, id: u16, version: u8) -> io::Result<Schema> {
    // SAFETY: plain data, for which all zeroes is a valid value.
    let mut descriptor: EVENT_DESCRIPTOR = unsafe { zeroed() };
    descriptor.Id = id;
    descriptor.Version = version;
    // SAFETY: both pointers are valid and the buffer is sized by the caller.
    schema_from(|buf, size| unsafe {
        TdhGetManifestEventInformation(provider, &descriptor, buf, size)
    })
}

fn schema_from(query: impl Fn(*mut TRACE_EVENT_INFO, *mut u32) -> u32) -> io::Result<Schema> {
    let mut size = 0;
    let code = query(null_mut(), &mut size);
    if code != ERROR_INSUFFICIENT_BUFFER {
        check(code)?;
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    // u64 elements, so the structure inside is properly aligned.
    let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
    let info = buffer.as_mut_ptr() as *mut TRACE_EVENT_INFO;
    check(query(info, &mut size))?;
    let base = info as *const u8;
    let bytes = size as usize;
    // SAFETY: Windows filled the buffer. Every offset is checked against its
    // size before use.
    unsafe {
        let count = (*info).TopLevelPropertyCount as usize;
        let first = &raw const (*info).EventPropertyInfoArray as *const EVENT_PROPERTY_INFO;
        let start = first as usize - base as usize;
        if start + count * size_of::<EVENT_PROPERTY_INFO>() > bytes {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let p = &*first.add(i);
            // Nested structures and arrays do not occur in the events we use.
            // The fields before one can still be read.
            if p.Flags & (PropertyStruct | PropertyParamCount) != 0 {
                break;
            }
            let from = p.NameOffset as usize;
            let name = std::slice::from_raw_parts(base.add(from.min(bytes)), bytes - from.min(bytes));
            let end = name.as_chunks::<2>().0.iter().position(|c| *c == [0, 0]).unwrap_or(0);
            let length = if p.Flags & PropertyParamLength != 0 {
                Length::Field(p.Anonymous3.lengthPropertyIndex as usize)
            } else if p.Flags & PropertyParamFixedLength != 0
                || (p.Anonymous1.nonStructType.InType as i32 == TDH_INTYPE_BINARY
                    && p.Anonymous3.length != 0)
            {
                Length::Fixed(p.Anonymous3.length as usize)
            } else {
                Length::Natural
            };
            out.push(Property {
                name: utf16(&name[..end * 2]),
                kind: p.Anonymous1.nonStructType.InType as i32,
                length,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_times_follow_the_clock_of_windows() {
        let now = Clock::now();
        let (second, ms) = (now.per_second, now.ms as u64);
        // As if the clock had been set 7 seconds ahead since we last looked.
        let mut clock = Clock { count: now.count - 5 * second, ms: now.ms - 12_000, ..now };
        assert_eq!(clock.time_of(clock.count - 2 * second), ms - 14_000, "seen before we last looked");
        assert!(clock.time_of(now.count).abs_diff(ms) < 500, "looked again");
        assert!(clock.time_of(now.count - 3 * second).abs_diff(ms - 3_000) < 500);
    }

    fn property(name: &str, kind: i32, length: Length) -> Property {
        Property { name: name.into(), kind, length }
    }

    fn utf16_bytes(text: &str) -> Vec<u8> {
        text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
    }

    const ADMIN_SID: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];

    #[test]
    fn decodes_mixed_fields_in_order() {
        let schema = vec![
            property("n", TDH_INTYPE_UINT32, Length::Natural),
            property("p", TDH_INTYPE_POINTER, Length::Natural),
            property("s", TDH_INTYPE_UNICODESTRING, Length::Natural),
            property("size", TDH_INTYPE_UINT16, Length::Natural),
            property("data", TDH_INTYPE_BINARY, Length::Field(3)),
            property("sid", TDH_INTYPE_SID, Length::Natural),
            property("last", TDH_INTYPE_ANSISTRING, Length::Natural),
        ];
        let mut data = vec![7, 0, 0, 0];
        data.extend(9u64.to_le_bytes());
        data.extend(utf16_bytes("héllo"));
        data.extend([3, 0, 1, 2, 3]);
        data.extend(ADMIN_SID);
        data.extend(b"end");
        let values = decode(&schema, &data, 8);
        let fields = Fields::new(Rc::new(schema), values);
        assert_eq!((fields.number("n"), fields.number("p")), (Some(7), Some(9)));
        assert_eq!(fields.text("s").unwrap(), "héllo");
        assert_eq!(fields.bytes("data").unwrap(), [1, 2, 3]);
        assert_eq!(sid_text(fields.bytes("sid").unwrap()).unwrap(), "S-1-5-32-544");
        assert_eq!(fields.text("last").unwrap(), "end");
    }

    #[test]
    fn classic_sid_can_be_present_or_absent() {
        let schema = vec![
            property("sid", TDH_INTYPE_WBEMSID, Length::Natural),
            property("next", TDH_INTYPE_UINT8, Length::Natural),
        ];
        let mut with = vec![1; 16];
        with.extend(ADMIN_SID);
        with.push(42);
        assert_eq!(decode(&schema, &with, 8)[..], [Value::Sid(&ADMIN_SID), Value::Number(42)]);
        assert_eq!(decode(&schema, &[0, 0, 0, 0, 42], 8)[..], [Value::Sid(&[]), Value::Number(42)]);
    }

    #[test]
    fn short_or_hostile_data_never_panics() {
        let kinds = [
            TDH_INTYPE_UINT64,
            TDH_INTYPE_UNICODESTRING,
            TDH_INTYPE_ANSISTRING,
            TDH_INTYPE_SID,
            TDH_INTYPE_WBEMSID,
            TDH_INTYPE_BINARY,
            TDH_INTYPE_POINTER,
        ];
        for kind in kinds {
            for length in [Length::Natural, Length::Fixed(5), Length::Field(0), Length::Field(9)] {
                let schema = vec![property("a", TDH_INTYPE_UINT8, Length::Natural), property("b", kind, length)];
                for n in 0..40 {
                    for fill in [0u8, 1, 255] {
                        decode(&schema, &vec![fill; n], 8);
                    }
                }
            }
        }
    }
}
