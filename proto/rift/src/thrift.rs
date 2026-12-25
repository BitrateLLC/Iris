//! Thrift's binary protocol, in which RIFT describes everything
//!
//! It says what type each field has, so that anything can be read without knowing what it means.

use std::collections::BTreeMap;

const STOP: u8 = 0;
const BOOL: u8 = 2;
const BYTE: u8 = 3;
const I16: u8 = 6;
const I32: u8 = 8;
const I64: u8 = 10;
const BINARY: u8 = 11;
const STRUCT: u8 = 12;
const MAP: u8 = 13;
const SET: u8 = 14;
const LIST: u8 = 15;

/// Nothing in RIFT is nested that deeply.
const DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Bool(bool),
    Byte(u8),
    I16(u16),
    I32(u32),
    I64(u64),
    Binary(Vec<u8>),
    Struct(Struct),
    Map(Vec<(Value, Value)>),
    List(Vec<Value>),
    Set(Vec<Value>),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Struct(BTreeMap<u16, Value>);

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn byte(&mut self) -> Option<u8> {
        Some(self.array::<1>()?[0])
    }

    fn len(&mut self) -> Option<usize> {
        let len = u32::from_be_bytes(self.array()?) as usize;
        // Everything takes at least a byte.
        (len <= self.0.len()).then_some(len)
    }

    fn value(&mut self, kind: u8, depth: usize) -> Option<Value> {
        let deeper = depth.checked_sub(1)?;
        Some(match kind {
            BOOL => Value::Bool(self.byte()? != 0),
            BYTE => Value::Byte(self.byte()?),
            I16 => Value::I16(u16::from_be_bytes(self.array()?)),
            I32 => Value::I32(u32::from_be_bytes(self.array()?)),
            I64 => Value::I64(u64::from_be_bytes(self.array()?)),
            BINARY => {
                let len = self.len()?;
                Value::Binary(self.take(len)?.to_vec())
            }
            STRUCT => Value::Struct(self.fields(deeper)?),
            MAP => {
                let [key, value] = self.array()?;
                let len = self.len()?;
                let entry = |_| Some((self.value(key, deeper)?, self.value(value, deeper)?));
                Value::Map((0..len).map(entry).collect::<Option<_>>()?)
            }
            SET | LIST => {
                let (is_set, kind) = (kind == SET, self.byte()?);
                let len = self.len()?;
                let all = (0..len).map(|_| self.value(kind, deeper));
                let all = all.collect::<Option<_>>()?;
                if is_set {
                    Value::Set(all)
                } else {
                    Value::List(all)
                }
            }
            _ => return None,
        })
    }

    fn fields(&mut self, depth: usize) -> Option<Struct> {
        let mut fields = BTreeMap::new();
        loop {
            let kind = self.byte()?;
            if kind == STOP {
                return Some(Struct(fields));
            }
            let id = u16::from_be_bytes(self.array()?);
            fields.insert(id, self.value(kind, depth)?);
        }
    }
}

impl Value {
    fn kind(&self) -> u8 {
        match self {
            Self::Bool(_) => BOOL,
            Self::Byte(_) => BYTE,
            Self::I16(_) => I16,
            Self::I32(_) => I32,
            Self::I64(_) => I64,
            Self::Binary(_) => BINARY,
            Self::Struct(_) => STRUCT,
            Self::Map(_) => MAP,
            Self::List(_) => LIST,
            Self::Set(_) => SET,
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        let count = |len: usize| (len as u32).to_be_bytes();
        match self {
            Self::Bool(b) => out.push(u8::from(*b)),
            Self::Byte(n) => out.push(*n),
            Self::I16(n) => out.extend(n.to_be_bytes()),
            Self::I32(n) => out.extend(n.to_be_bytes()),
            Self::I64(n) => out.extend(n.to_be_bytes()),
            Self::Binary(bytes) => {
                out.extend(count(bytes.len()));
                out.extend(bytes);
            }
            Self::Struct(fields) => fields.write(out),
            Self::Map(all) => {
                // Nobody looks at the types of an empty one.
                let kinds = all.first().map(|(k, v)| [k.kind(), v.kind()]);
                out.extend(kinds.unwrap_or([STRUCT, STRUCT]));
                out.extend(count(all.len()));
                for (key, value) in all {
                    key.write(out);
                    value.write(out);
                }
            }
            Self::List(all) | Self::Set(all) => {
                out.push(all.first().map_or(STRUCT, Self::kind));
                out.extend(count(all.len()));
                all.iter().for_each(|value| value.write(out));
            }
        }
    }

    pub fn as_struct(&self) -> Option<&Struct> {
        match self {
            Self::Struct(s) => Some(s),
            _ => None,
        }
    }

    /// Any number, without its sign
    pub fn number(&self) -> Option<u64> {
        match self {
            Self::Byte(n) => Some((*n).into()),
            Self::I16(n) => Some((*n).into()),
            Self::I32(n) => Some((*n).into()),
            Self::I64(n) => Some(*n),
            _ => None,
        }
    }
}

impl Struct {
    /// Reads all of `data`.
    pub fn parse(data: &[u8]) -> Option<Self> {
        let mut reader = Reader(data);
        let fields = reader.fields(DEPTH)?;
        reader.0.is_empty().then_some(fields)
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        for (id, value) in &self.0 {
            out.push(value.kind());
            out.extend(id.to_be_bytes());
            value.write(out);
        }
        out.push(STOP);
    }

    pub fn with(mut self, id: u16, value: Value) -> Self {
        self.0.insert(id, value);
        self
    }

    pub fn with_some(self, id: u16, value: Option<Value>) -> Self {
        match value {
            Some(value) => self.with(id, value),
            None => self,
        }
    }

    pub fn get(&self, id: u16) -> Option<&Value> {
        self.0.get(&id)
    }

    /// The field that is there first, which is the only one in a union
    pub fn first(&self) -> Option<(u16, &Value)> {
        self.0.first_key_value().map(|(id, value)| (*id, value))
    }

    /// `None` as well if it is too large
    pub fn number<T: TryFrom<u64>>(&self, id: u16) -> Option<T> {
        self.get(id)?.number()?.try_into().ok()
    }

    pub fn bool(&self, id: u16) -> Option<bool> {
        match self.get(id)? {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn inner(&self, id: u16) -> Option<&Struct> {
        self.get(id)?.as_struct()
    }

    pub fn text(&self, id: u16) -> Option<String> {
        match self.get(id)? {
            Value::Binary(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
            _ => None,
        }
    }

    /// A list or a set. There is nothing in one that is not there.
    pub fn list(&self, id: u16) -> &[Value] {
        match self.get(id) {
            Some(Value::List(all) | Value::Set(all)) => all,
            _ => &[],
        }
    }

    pub fn map(&self, id: u16) -> &[(Value, Value)] {
        match self.get(id) {
            Some(Value::Map(all)) => all,
            _ => &[],
        }
    }
}
