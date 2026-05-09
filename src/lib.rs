#![cfg_attr(not(feature = "std"), no_std)]

//! Dependency-free filesystem contracts for the Alani MVK.
//!
//! This crate owns the public skeleton for VFS requests, path validation,
//! inode metadata, mount tables, journaling hooks, and file capabilities.
//! Sibling repositories remain represented as Cargo metadata until their
//! public APIs stabilize.

pub mod inode;
pub mod journal;
pub mod mount;
pub mod path;
pub mod vfs;

pub use inode::{
    FileMode, InodeDescriptor, InodeId, InodeKind, InodeMetadata, InodeState, InodeTable,
    MAX_INODE_LABEL_LEN,
};
pub use journal::{
    JournalDescriptor, JournalEntry, JournalOperation, JournalSegment, JournalState,
    JournalSummary, MAX_JOURNAL_NOTE_LEN,
};
pub use mount::{
    FileSystemType, MountDescriptor, MountEntry, MountFlags, MountId, MountState, MountTable,
    MAX_MOUNT_LABEL_LEN,
};
pub use path::{
    PathDescriptor, PathKind, PathRef, PathValidation, MAX_COMPONENT_LEN, MAX_PATH_COMPONENTS,
    MAX_PATH_LEN,
};
pub use vfs::{
    DirectoryEntry, OpenMode, ResolvedNode, VfsDescriptor, VfsHandle, VfsOperation, VfsRequest,
    VfsResultRecord, VfsTransaction,
};

/// Repository name.
pub const REPOSITORY: &str = "alani-filesystem";

/// Crate version.
pub const VERSION: &str = "0.1.0";

/// Public module names exposed by this crate.
pub const MODULES: &[&str] = &["vfs", "inode", "path", "mount", "journal"];

/// Feature bit for path normalization and validation.
pub const FILESYSTEM_FEATURE_PATHS: u64 = 1 << 0;
/// Feature bit for inode metadata and tables.
pub const FILESYSTEM_FEATURE_INODES: u64 = 1 << 1;
/// Feature bit for mount tables.
pub const FILESYSTEM_FEATURE_MOUNTS: u64 = 1 << 2;
/// Feature bit for VFS request contracts.
pub const FILESYSTEM_FEATURE_VFS: u64 = 1 << 3;
/// Feature bit for journaling hooks.
pub const FILESYSTEM_FEATURE_JOURNAL: u64 = 1 << 4;
/// Feature bit for file capabilities.
pub const FILESYSTEM_FEATURE_CAPABILITIES: u64 = 1 << 5;
/// Feature bit for audit and trace metadata.
pub const FILESYSTEM_FEATURE_AUDIT_TRACE: u64 = 1 << 6;

/// All filesystem feature bits known by this crate version.
pub const FILESYSTEM_KNOWN_FEATURES: u64 = FILESYSTEM_FEATURE_PATHS
    | FILESYSTEM_FEATURE_INODES
    | FILESYSTEM_FEATURE_MOUNTS
    | FILESYSTEM_FEATURE_VFS
    | FILESYSTEM_FEATURE_JOURNAL
    | FILESYSTEM_FEATURE_CAPABILITIES
    | FILESYSTEM_FEATURE_AUDIT_TRACE;

/// Right to read file data or directory entries.
pub const FS_RIGHT_READ: u64 = 1 << 0;
/// Right to write existing file data.
pub const FS_RIGHT_WRITE: u64 = 1 << 1;
/// Right to execute a file or traverse a directory.
pub const FS_RIGHT_EXECUTE: u64 = 1 << 2;
/// Right to create files or directories.
pub const FS_RIGHT_CREATE: u64 = 1 << 3;
/// Right to delete directory entries.
pub const FS_RIGHT_DELETE: u64 = 1 << 4;
/// Right to rename directory entries.
pub const FS_RIGHT_RENAME: u64 = 1 << 5;
/// Right to mount or unmount filesystems.
pub const FS_RIGHT_MOUNT: u64 = 1 << 6;
/// Right to append journal evidence.
pub const FS_RIGHT_JOURNAL_APPEND: u64 = 1 << 7;
/// Right to query filesystem metadata.
pub const FS_RIGHT_STAT: u64 = 1 << 8;
/// Administrative filesystem right.
pub const FS_RIGHT_ADMIN: u64 = 1 << 9;

/// All filesystem rights known by this crate version.
pub const FS_KNOWN_RIGHTS: u64 = FS_RIGHT_READ
    | FS_RIGHT_WRITE
    | FS_RIGHT_EXECUTE
    | FS_RIGHT_CREATE
    | FS_RIGHT_DELETE
    | FS_RIGHT_RENAME
    | FS_RIGHT_MOUNT
    | FS_RIGHT_JOURNAL_APPEND
    | FS_RIGHT_STAT
    | FS_RIGHT_ADMIN;

/// Trace flag indicating sampled trace metadata.
pub const TRACE_FLAG_SAMPLED: u32 = 1 << 0;
/// Trace flag indicating debug metadata is enabled.
pub const TRACE_FLAG_DEBUG: u32 = 1 << 1;
/// Trace flags known by this crate version.
pub const TRACE_KNOWN_FLAGS: u32 = TRACE_FLAG_SAMPLED | TRACE_FLAG_DEBUG;

/// Result alias used by filesystem validation APIs.
pub type FileSystemResult<T> = Result<T, FileSystemError>;

/// Error taxonomy for filesystem paths, inodes, mounts, VFS, and journals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileSystemError {
    /// Required field was omitted.
    MissingField,
    /// String metadata exceeded a documented maximum.
    FieldTooLong,
    /// Reserved flag, mode, or capability bits were present.
    ReservedBits,
    /// Path is malformed or not permitted.
    InvalidPath,
    /// Path component count exceeded bounds.
    TooManyComponents,
    /// Inode metadata or lifecycle state was invalid.
    InvalidInode,
    /// Inode identifier already exists.
    DuplicateInode,
    /// Inode could not be found.
    InodeNotFound,
    /// Mount metadata or lifecycle state was invalid.
    InvalidMount,
    /// Mount identifier or path already exists.
    DuplicateMount,
    /// Mount could not be found.
    MountNotFound,
    /// Required filesystem capability was missing.
    AccessDenied,
    /// Requested operation is not supported by the target.
    UnsupportedOperation,
    /// Operation was attempted against a read-only target.
    ReadOnly,
    /// Operation requires journaling evidence.
    JournalRequired,
    /// Journal metadata, order, or integrity state was invalid.
    InvalidJournal,
    /// Operation would exceed fixed-capacity storage.
    CapacityExceeded,
    /// Path, inode, mount, or journal state is closed or sealed.
    Closed,
    /// Trace context was malformed.
    InvalidTrace,
    /// Sensitive metadata lacked an acceptable redaction state.
    SensitiveData,
    /// Internal invariant failed.
    Internal,
}

impl FileSystemError {
    /// Stable reason label for diagnostics and tests.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::MissingField => "missing_field",
            Self::FieldTooLong => "field_too_long",
            Self::ReservedBits => "reserved_bits",
            Self::InvalidPath => "invalid_path",
            Self::TooManyComponents => "too_many_components",
            Self::InvalidInode => "invalid_inode",
            Self::DuplicateInode => "duplicate_inode",
            Self::InodeNotFound => "inode_not_found",
            Self::InvalidMount => "invalid_mount",
            Self::DuplicateMount => "duplicate_mount",
            Self::MountNotFound => "mount_not_found",
            Self::AccessDenied => "access_denied",
            Self::UnsupportedOperation => "unsupported_operation",
            Self::ReadOnly => "read_only",
            Self::JournalRequired => "journal_required",
            Self::InvalidJournal => "invalid_journal",
            Self::CapacityExceeded => "capacity_exceeded",
            Self::Closed => "closed",
            Self::InvalidTrace => "invalid_trace",
            Self::SensitiveData => "sensitive_data",
            Self::Internal => "internal",
        }
    }

    /// Returns `true` when this error represents a fail-closed trust boundary.
    pub const fn is_security_relevant(self) -> bool {
        matches!(
            self,
            Self::ReservedBits
                | Self::InvalidPath
                | Self::AccessDenied
                | Self::ReadOnly
                | Self::JournalRequired
                | Self::InvalidJournal
                | Self::InvalidTrace
                | Self::SensitiveData
        )
    }
}

/// File capability bitset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileRights(pub u64);

impl FileRights {
    /// Empty rights set.
    pub const EMPTY: Self = Self(0);
    /// Read right.
    pub const READ: Self = Self(FS_RIGHT_READ);
    /// Write right.
    pub const WRITE: Self = Self(FS_RIGHT_WRITE);
    /// Execute or traverse right.
    pub const EXECUTE: Self = Self(FS_RIGHT_EXECUTE);
    /// Create right.
    pub const CREATE: Self = Self(FS_RIGHT_CREATE);
    /// Delete right.
    pub const DELETE: Self = Self(FS_RIGHT_DELETE);
    /// Rename right.
    pub const RENAME: Self = Self(FS_RIGHT_RENAME);
    /// Mount right.
    pub const MOUNT: Self = Self(FS_RIGHT_MOUNT);
    /// Journal append right.
    pub const JOURNAL_APPEND: Self = Self(FS_RIGHT_JOURNAL_APPEND);
    /// Stat right.
    pub const STAT: Self = Self(FS_RIGHT_STAT);
    /// Admin right.
    pub const ADMIN: Self = Self(FS_RIGHT_ADMIN);

    /// Creates rights from raw bits.
    pub const fn from_bits(bits: u64) -> FileSystemResult<Self> {
        if bits & !FS_KNOWN_RIGHTS != 0 {
            return Err(FileSystemError::ReservedBits);
        }
        Ok(Self(bits))
    }

    /// Returns raw bits.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Returns `true` when all required rights are present.
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    /// Combines two rights sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Requires a rights set.
    pub const fn require(self, required: Self) -> FileSystemResult<()> {
        if self.0 & !FS_KNOWN_RIGHTS != 0 {
            return Err(FileSystemError::ReservedBits);
        }
        if !self.contains(required) {
            return Err(FileSystemError::AccessDenied);
        }
        Ok(())
    }
}

/// Data sensitivity classification for diagnostics and path metadata.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataClass {
    /// Public data.
    Public = 0,
    /// Operational metadata.
    Operational = 1,
    /// Sensitive data requiring redaction.
    Sensitive = 2,
    /// Secret data that must not be broadly exported.
    Secret = 3,
}

impl DataClass {
    /// Stable class label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Operational => "operational",
            Self::Sensitive => "sensitive",
            Self::Secret => "secret",
        }
    }

    /// Returns `true` when broad diagnostics require redaction.
    pub const fn requires_redaction(self) -> bool {
        matches!(self, Self::Sensitive | Self::Secret)
    }
}

/// Redaction state for filesystem diagnostics.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RedactionState {
    /// No redaction required.
    Public = 0,
    /// Operational metadata only.
    Operational = 1,
    /// Sensitive fields were redacted.
    SensitiveRedacted = 2,
    /// Secret fields were redacted.
    SecretRedacted = 3,
    /// Sensitive or secret fields remain present.
    Unredacted = 4,
}

impl RedactionState {
    /// Stable redaction label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Operational => "operational",
            Self::SensitiveRedacted => "sensitive_redacted",
            Self::SecretRedacted => "secret_redacted",
            Self::Unredacted => "unredacted",
        }
    }

    /// Returns `true` when this redaction state satisfies the data class.
    pub const fn satisfies(self, data_class: DataClass) -> bool {
        match data_class {
            DataClass::Public | DataClass::Operational => true,
            DataClass::Sensitive => {
                matches!(self, Self::SensitiveRedacted | Self::SecretRedacted)
            }
            DataClass::Secret => matches!(self, Self::SecretRedacted),
        }
    }
}

/// Trace context propagated through filesystem operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraceContext {
    /// Stable trace identifier.
    pub trace_id: u64,
    /// Current span identifier.
    pub span_id: u64,
    /// Parent span identifier.
    pub parent_span_id: u64,
    /// Trace flags.
    pub flags: u32,
}

impl TraceContext {
    /// Empty trace context.
    pub const EMPTY: Self = Self {
        trace_id: 0,
        span_id: 0,
        parent_span_id: 0,
        flags: 0,
    };

    /// Creates a root trace context.
    pub const fn root(trace_id: u64, span_id: u64) -> Self {
        Self {
            trace_id,
            span_id,
            parent_span_id: 0,
            flags: TRACE_FLAG_SAMPLED,
        }
    }

    /// Creates a child span context.
    pub const fn child(self, span_id: u64) -> Self {
        Self {
            trace_id: self.trace_id,
            span_id,
            parent_span_id: self.span_id,
            flags: self.flags,
        }
    }

    /// Returns `true` when trace identifiers are present.
    pub const fn is_present(self) -> bool {
        self.trace_id != 0 || self.span_id != 0 || self.parent_span_id != 0
    }

    /// Validates trace metadata.
    pub const fn validate(self) -> FileSystemResult<()> {
        if self.flags & !TRACE_KNOWN_FLAGS != 0 {
            return Err(FileSystemError::ReservedBits);
        }
        if !self.is_present() {
            return Ok(());
        }
        if self.trace_id == 0 || self.span_id == 0 {
            return Err(FileSystemError::InvalidTrace);
        }
        Ok(())
    }
}

/// Implementation maturity marker for generated repository metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComponentStatus {
    /// API is present as a draft skeleton.
    Draft,
    /// API is implemented enough for host-mode experimentation.
    Experimental,
    /// API is compatible and stable.
    Stable,
}

/// Stable component identity record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ComponentInfo {
    /// Repository name.
    pub repository: &'static str,
    /// Crate version.
    pub version: &'static str,
    /// Current implementation status.
    pub status: ComponentStatus,
}

/// Returns stable component identity metadata.
pub const fn component_info() -> ComponentInfo {
    ComponentInfo {
        repository: REPOSITORY,
        version: VERSION,
        status: ComponentStatus::Experimental,
    }
}

/// Returns the repository name.
pub const fn repository_name() -> &'static str {
    REPOSITORY
}

/// Returns public module names.
pub fn module_names() -> &'static [&'static str] {
    MODULES
}

/// Compact root view of the filesystem crate contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileSystemCatalog {
    /// Repository name.
    pub repository: &'static str,
    /// Crate version.
    pub version: &'static str,
    /// Feature bitmap.
    pub features: u64,
    /// Known file right bits.
    pub known_rights: u64,
    /// Maximum path length.
    pub max_path_len: usize,
    /// Maximum component count.
    pub max_path_components: usize,
}

impl FileSystemCatalog {
    /// Current filesystem catalog.
    pub const CURRENT: Self = Self {
        repository: REPOSITORY,
        version: VERSION,
        features: FILESYSTEM_KNOWN_FEATURES,
        known_rights: FS_KNOWN_RIGHTS,
        max_path_len: MAX_PATH_LEN,
        max_path_components: MAX_PATH_COMPONENTS,
    };

    /// Returns the current catalog.
    pub const fn current() -> Self {
        Self::CURRENT
    }

    /// Validates catalog metadata.
    pub const fn validate(self) -> FileSystemResult<()> {
        if self.repository.is_empty() || self.version.is_empty() {
            return Err(FileSystemError::MissingField);
        }
        if self.features & !FILESYSTEM_KNOWN_FEATURES != 0
            || self.known_rights & !FS_KNOWN_RIGHTS != 0
        {
            return Err(FileSystemError::ReservedBits);
        }
        if self.max_path_len == 0 || self.max_path_components == 0 {
            return Err(FileSystemError::InvalidPath);
        }
        Ok(())
    }
}

/// Current filesystem catalog.
pub const FILESYSTEM_CATALOG: FileSystemCatalog = FileSystemCatalog::CURRENT;

/// Returns the current filesystem catalog.
pub const fn filesystem_catalog() -> FileSystemCatalog {
    FileSystemCatalog::CURRENT
}
