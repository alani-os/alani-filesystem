//! Inode identity, metadata, modes, and fixed-capacity inode tables.

use crate::{DataClass, FileRights, FileSystemError, FileSystemResult, RedactionState};

/// Maximum inode label length.
pub const MAX_INODE_LABEL_LEN: usize = 128;

/// Stable inode identifier.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InodeId(pub u64);

impl InodeId {
    /// Invalid inode identifier.
    pub const INVALID: Self = Self(0);

    /// Creates an inode identifier.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns raw identifier.
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Validates the identifier.
    pub const fn validate(self) -> FileSystemResult<()> {
        if self.0 == 0 {
            return Err(FileSystemError::InvalidInode);
        }
        Ok(())
    }
}

/// Inode object kind.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InodeKind {
    /// Regular file.
    File = 0,
    /// Directory.
    Directory = 1,
    /// Symbolic link.
    Symlink = 2,
    /// Device node.
    Device = 3,
    /// Pipe or stream endpoint.
    Pipe = 4,
    /// Audit log segment.
    AuditLog = 5,
}

impl InodeKind {
    /// Stable kind label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
            Self::Symlink => "symlink",
            Self::Device => "device",
            Self::Pipe => "pipe",
            Self::AuditLog => "audit_log",
        }
    }

    /// Returns `true` when the inode can contain directory entries.
    pub const fn is_directory(self) -> bool {
        matches!(self, Self::Directory)
    }
}

/// Inode lifecycle state.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InodeState {
    /// Allocated but not linked.
    Allocated = 0,
    /// Linked into a namespace.
    Linked = 1,
    /// Open by at least one handle.
    Open = 2,
    /// Metadata or data is dirty.
    Dirty = 3,
    /// Sealed against writes.
    Sealed = 4,
    /// Removed from namespace.
    Removed = 5,
}

impl InodeState {
    /// Stable state label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Allocated => "allocated",
            Self::Linked => "linked",
            Self::Open => "open",
            Self::Dirty => "dirty",
            Self::Sealed => "sealed",
            Self::Removed => "removed",
        }
    }

    /// Returns `true` when reads are allowed.
    pub const fn allows_read(self) -> bool {
        !matches!(self, Self::Removed)
    }

    /// Returns `true` when writes are allowed.
    pub const fn allows_write(self) -> bool {
        matches!(self, Self::Linked | Self::Open | Self::Dirty)
    }
}

/// POSIX-like file mode subset used by the skeleton.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileMode(pub u16);

impl FileMode {
    /// Empty mode.
    pub const EMPTY: Self = Self(0);
    /// Owner read.
    pub const OWNER_READ: Self = Self(0o400);
    /// Owner write.
    pub const OWNER_WRITE: Self = Self(0o200);
    /// Owner execute.
    pub const OWNER_EXECUTE: Self = Self(0o100);
    /// Group read.
    pub const GROUP_READ: Self = Self(0o040);
    /// Group write.
    pub const GROUP_WRITE: Self = Self(0o020);
    /// Group execute.
    pub const GROUP_EXECUTE: Self = Self(0o010);
    /// Other read.
    pub const OTHER_READ: Self = Self(0o004);
    /// Other write.
    pub const OTHER_WRITE: Self = Self(0o002);
    /// Other execute.
    pub const OTHER_EXECUTE: Self = Self(0o001);

    /// All known mode bits.
    pub const KNOWN_BITS: u16 = 0o777;

    /// Creates a mode from raw bits.
    pub const fn from_bits(bits: u16) -> FileSystemResult<Self> {
        if bits & !Self::KNOWN_BITS != 0 {
            return Err(FileSystemError::ReservedBits);
        }
        Ok(Self(bits))
    }

    /// Returns raw bits.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Returns `true` when all bits are present.
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    /// Combines modes.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Inode metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InodeMetadata<'a> {
    /// Inode identifier.
    pub id: InodeId,
    /// Parent inode.
    pub parent: InodeId,
    /// Label or basename.
    pub label: &'a str,
    /// Inode kind.
    pub kind: InodeKind,
    /// Lifecycle state.
    pub state: InodeState,
    /// File size in bytes.
    pub size: u64,
    /// Link count.
    pub link_count: u32,
    /// File mode bits.
    pub mode: FileMode,
    /// Required rights for access.
    pub required_rights: FileRights,
    /// Data class.
    pub data_class: DataClass,
    /// Redaction state.
    pub redaction: RedactionState,
    /// Monotonic metadata version.
    pub version: u64,
}

impl<'a> InodeMetadata<'a> {
    /// Creates inode metadata.
    pub const fn new(id: InodeId, parent: InodeId, label: &'a str, kind: InodeKind) -> Self {
        Self {
            id,
            parent,
            label,
            kind,
            state: InodeState::Linked,
            size: 0,
            link_count: 1,
            mode: FileMode(0o600),
            required_rights: FileRights(crate::FS_RIGHT_READ | crate::FS_RIGHT_STAT),
            data_class: DataClass::Operational,
            redaction: RedactionState::Operational,
            version: 1,
        }
    }

    /// Creates root directory metadata.
    pub const fn root(id: InodeId) -> Self {
        Self {
            id,
            parent: id,
            label: "/",
            kind: InodeKind::Directory,
            state: InodeState::Linked,
            size: 0,
            link_count: 1,
            mode: FileMode(0o755),
            required_rights: FileRights(crate::FS_RIGHT_READ | crate::FS_RIGHT_EXECUTE),
            data_class: DataClass::Operational,
            redaction: RedactionState::Operational,
            version: 1,
        }
    }

    /// Sets state.
    pub const fn with_state(mut self, state: InodeState) -> Self {
        self.state = state;
        self
    }

    /// Sets size.
    pub const fn with_size(mut self, size: u64) -> Self {
        self.size = size;
        self
    }

    /// Sets mode.
    pub const fn with_mode(mut self, mode: FileMode) -> Self {
        self.mode = mode;
        self
    }

    /// Sets required rights.
    pub const fn with_required_rights(mut self, required_rights: FileRights) -> Self {
        self.required_rights = required_rights;
        self
    }

    /// Sets data class.
    pub const fn with_class(mut self, data_class: DataClass, redaction: RedactionState) -> Self {
        self.data_class = data_class;
        self.redaction = redaction;
        self
    }

    /// Validates inode metadata.
    pub fn validate(self) -> FileSystemResult<()> {
        self.id.validate()?;
        self.parent.validate()?;
        if self.label.is_empty() {
            return Err(FileSystemError::MissingField);
        }
        if self.label.len() > MAX_INODE_LABEL_LEN {
            return Err(FileSystemError::FieldTooLong);
        }
        FileMode::from_bits(self.mode.bits())?;
        FileRights::from_bits(self.required_rights.bits())?;
        if self.link_count == 0 || self.version == 0 {
            return Err(FileSystemError::InvalidInode);
        }
        if matches!(self.state, InodeState::Removed) {
            return Err(FileSystemError::Closed);
        }
        if !self.redaction.satisfies(self.data_class) {
            return Err(FileSystemError::SensitiveData);
        }
        Ok(())
    }

    /// Requires rights for this inode.
    pub const fn require(self, rights: FileRights) -> FileSystemResult<()> {
        match rights.require(self.required_rights) {
            Ok(()) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

/// Fixed-capacity inode table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InodeTable<'a, const N: usize> {
    inodes: [Option<InodeMetadata<'a>>; N],
    len: usize,
}

impl<'a, const N: usize> InodeTable<'a, N> {
    /// Creates an empty inode table.
    pub const fn new() -> Self {
        Self {
            inodes: [None; N],
            len: 0,
        }
    }

    /// Returns inode count.
    pub const fn len(self) -> usize {
        self.len
    }

    /// Returns `true` when no inodes are registered.
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    /// Inserts an inode.
    pub fn insert(&mut self, inode: InodeMetadata<'a>) -> FileSystemResult<()> {
        if self.len >= N {
            return Err(FileSystemError::CapacityExceeded);
        }
        inode.validate()?;
        if self.contains_id(inode.id) {
            return Err(FileSystemError::DuplicateInode);
        }
        self.inodes[self.len] = Some(inode);
        self.len += 1;
        Ok(())
    }

    /// Returns `true` when an id exists.
    pub fn contains_id(self, id: InodeId) -> bool {
        self.find_index(id).is_some()
    }

    /// Gets inode metadata.
    pub fn get(self, id: InodeId) -> Option<InodeMetadata<'a>> {
        self.find_index(id).and_then(|index| self.inodes[index])
    }

    /// Updates inode state.
    pub fn set_state(&mut self, id: InodeId, state: InodeState) -> FileSystemResult<()> {
        let Some(index) = self.find_index(id) else {
            return Err(FileSystemError::InodeNotFound);
        };
        let Some(mut inode) = self.inodes[index] else {
            return Err(FileSystemError::Internal);
        };
        inode.state = state;
        inode.version += 1;
        self.inodes[index] = Some(inode);
        Ok(())
    }

    fn find_index(self, id: InodeId) -> Option<usize> {
        let mut index = 0;
        while index < self.len {
            if self.inodes[index].is_some_and(|inode| inode.id == id) {
                return Some(index);
            }
            index += 1;
        }
        None
    }
}

impl<'a, const N: usize> Default for InodeTable<'a, N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Module boundary descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InodeDescriptor<'a> {
    /// Human-readable descriptor name.
    pub name: &'a str,
    /// Descriptor version.
    pub version: u32,
}

impl<'a> InodeDescriptor<'a> {
    /// Creates an inode descriptor.
    pub const fn new(name: &'a str, version: u32) -> Self {
        Self { name, version }
    }
}
