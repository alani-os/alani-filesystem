//! Path validation and normalized path metadata.

use crate::{DataClass, FileSystemError, FileSystemResult, RedactionState};

/// Maximum path length in bytes.
pub const MAX_PATH_LEN: usize = 4096;
/// Maximum path component length in bytes.
pub const MAX_COMPONENT_LEN: usize = 255;
/// Maximum path components accepted by the skeleton.
pub const MAX_PATH_COMPONENTS: usize = 64;

/// Module boundary descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PathDescriptor<'a> {
    /// Human-readable descriptor name.
    pub name: &'a str,
    /// Descriptor version.
    pub version: u32,
}

impl<'a> PathDescriptor<'a> {
    /// Creates a path descriptor.
    pub const fn new(name: &'a str, version: u32) -> Self {
        Self { name, version }
    }
}

/// Path kind.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathKind {
    /// Absolute path beginning with `/`.
    Absolute = 0,
    /// Relative path, allowed only in explicitly scoped resolution.
    Relative = 1,
    /// Mount root path.
    MountRoot = 2,
}

impl PathKind {
    /// Stable kind label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Absolute => "absolute",
            Self::Relative => "relative",
            Self::MountRoot => "mount_root",
        }
    }
}

/// Result of path validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathValidation {
    /// Component count.
    pub components: usize,
    /// Whether the path is absolute.
    pub absolute: bool,
    /// Whether parent traversal was present.
    pub parent_traversal: bool,
    /// Whether the path has repeated separators.
    pub repeated_separator: bool,
}

impl PathValidation {
    /// Returns `true` when the path can be considered normalized.
    pub const fn normalized(self) -> bool {
        !self.parent_traversal && !self.repeated_separator
    }
}

/// Borrowed filesystem path with validation policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathRef<'a> {
    /// Path text.
    pub value: &'a str,
    /// Path kind.
    pub kind: PathKind,
    /// Data class for diagnostics.
    pub data_class: DataClass,
    /// Redaction state.
    pub redaction: RedactionState,
}

impl<'a> PathRef<'a> {
    /// Creates an absolute path reference.
    pub const fn absolute(value: &'a str) -> Self {
        Self {
            value,
            kind: PathKind::Absolute,
            data_class: DataClass::Operational,
            redaction: RedactionState::Operational,
        }
    }

    /// Creates a relative path reference.
    pub const fn relative(value: &'a str) -> Self {
        Self {
            value,
            kind: PathKind::Relative,
            data_class: DataClass::Operational,
            redaction: RedactionState::Operational,
        }
    }

    /// Creates a mount root path reference.
    pub const fn mount_root(value: &'a str) -> Self {
        Self {
            value,
            kind: PathKind::MountRoot,
            data_class: DataClass::Operational,
            redaction: RedactionState::Operational,
        }
    }

    /// Sets diagnostic classification.
    pub const fn with_class(mut self, data_class: DataClass, redaction: RedactionState) -> Self {
        self.data_class = data_class;
        self.redaction = redaction;
        self
    }

    /// Returns `true` when this path is the filesystem root.
    pub const fn is_root(self) -> bool {
        self.value.len() == 1 && self.value.as_bytes()[0] == b'/'
    }

    /// Returns validation metadata without applying policy.
    pub fn inspect(self) -> FileSystemResult<PathValidation> {
        if self.value.is_empty() {
            return Err(FileSystemError::MissingField);
        }
        if self.value.len() > MAX_PATH_LEN {
            return Err(FileSystemError::FieldTooLong);
        }
        if !self.redaction.satisfies(self.data_class) {
            return Err(FileSystemError::SensitiveData);
        }

        let bytes = self.value.as_bytes();
        let absolute = bytes[0] == b'/';
        let mut components = 0;
        let mut current_len = 0;
        let mut repeated_separator = false;
        let mut parent_traversal = false;
        let mut last_was_separator = false;
        let mut component_start = 0;

        for (index, byte) in bytes.iter().copied().enumerate() {
            if byte == 0 {
                return Err(FileSystemError::InvalidPath);
            }
            if byte == b'/' {
                if last_was_separator && index != 0 {
                    repeated_separator = true;
                }
                if current_len > 0 {
                    components += 1;
                    validate_component(&self.value[component_start..index], current_len)?;
                }
                current_len = 0;
                last_was_separator = true;
                component_start = index + 1;
            } else {
                if current_len == 0 {
                    component_start = index;
                }
                current_len += 1;
                last_was_separator = false;
            }
        }

        if current_len > 0 {
            components += 1;
            let component = &self.value[component_start..];
            if component == ".." {
                parent_traversal = true;
            }
            validate_component(component, current_len)?;
        }

        if components > MAX_PATH_COMPONENTS {
            return Err(FileSystemError::TooManyComponents);
        }

        Ok(PathValidation {
            components,
            absolute,
            parent_traversal,
            repeated_separator,
        })
    }

    /// Validates the path against its declared kind.
    pub fn validate(self) -> FileSystemResult<()> {
        let validation = self.inspect()?;
        match self.kind {
            PathKind::Absolute => {
                if !validation.absolute {
                    return Err(FileSystemError::InvalidPath);
                }
            }
            PathKind::Relative => {
                if validation.absolute {
                    return Err(FileSystemError::InvalidPath);
                }
            }
            PathKind::MountRoot => {
                if !validation.absolute {
                    return Err(FileSystemError::InvalidPath);
                }
            }
        }
        if !validation.normalized() {
            return Err(FileSystemError::InvalidPath);
        }
        Ok(())
    }

    /// Returns `true` when `candidate` is under this path prefix.
    pub fn contains(self, candidate: PathRef<'_>) -> bool {
        if self.is_root() {
            return candidate.value.as_bytes().first() == Some(&b'/');
        }
        if !candidate.value.starts_with(self.value) {
            return false;
        }
        let prefix_len = self.value.len();
        candidate.value.len() == prefix_len
            || candidate.value.as_bytes().get(prefix_len) == Some(&b'/')
    }
}

fn validate_component(component: &str, len: usize) -> FileSystemResult<()> {
    if len > MAX_COMPONENT_LEN {
        return Err(FileSystemError::FieldTooLong);
    }
    if component == "." || component == ".." {
        return Err(FileSystemError::InvalidPath);
    }
    Ok(())
}
