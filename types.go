package main

// DBContent is the central in-memory representation of a KeePass database.
// It mirrors the SQLite schema exactly and is used as the bridge between the
// KeePass (.kdbx) format and the SQLite format.
type DBContent struct {
	Metadata           map[string]string
	DatabaseCustomData []DBCustomDataItem
	CustomIcons        []DBCustomIcon
	Groups             []DBGroup
	GroupCustomData    []DBGroupCustomData
	Entries            []DBEntry
	EntryFields        []DBEntryField
	EntryCustomData    []DBEntryCustomData
	AutoTypeAssocs     []DBAutoTypeAssoc
	Attachments        []DBAttachment
	EntryHistory       []DBHistoryEntry
	HistoryFields      []DBHistoryField
	DeletedObjects     []DBDeletedObject
}

// DBGroup mirrors the `groups` table.
type DBGroup struct {
	UUID                    string
	ParentUUID              string // empty string for root group
	Name                    string
	Notes                   string
	IconID                  int64
	CustomIconUUID          string
	IsExpanded              bool
	DefaultAutoTypeSequence string
	EnableAutoType          *bool // nil = inherit from parent
	EnableSearching         *bool // nil = inherit from parent
	LastTopVisibleEntry     string
	TimesCreated            string // ISO 8601, may be empty
	TimesModified           string
	TimesAccessed           string
	TimesLocationChanged    string
	TimesExpiry             string
	TimesExpires            bool
	TimesUsageCount         int64
	SortOrder               int
}

// DBGroupCustomData mirrors the `group_custom_data` table.
type DBGroupCustomData struct {
	GroupUUID             string
	Key                   string
	Value                 string
	LastModificationTime  string // ISO 8601, may be empty
}

// DBEntry mirrors the `entries` table.
type DBEntry struct {
	UUID                    string
	GroupUUID               string
	IconID                  int64
	CustomIconUUID          string
	ForegroundColor         string
	BackgroundColor         string
	OverrideURL             string
	Tags                    string
	TimesCreated            string
	TimesModified           string
	TimesAccessed           string
	TimesLocationChanged    string
	TimesExpiry             string
	TimesExpires            bool
	TimesUsageCount         int64
	AutoTypeEnabled         bool
	AutoTypeObfuscation     int64
	AutoTypeDefaultSequence string
	SortOrder               int
}

// DBEntryField mirrors the `entry_fields` table.
type DBEntryField struct {
	EntryUUID   string
	Key         string
	Value       string
	IsProtected bool
}

// DBEntryCustomData mirrors the `entry_custom_data` table.
// Note: LastModificationTime is not populated by gokeepasslib in this version.
type DBEntryCustomData struct {
	EntryUUID string
	Key       string
	Value     string
}

// DBAutoTypeAssoc mirrors the `autotype_associations` table.
type DBAutoTypeAssoc struct {
	EntryUUID string
	Window    string
	Sequence  string
}

// DBAttachment mirrors the `attachments` table.
type DBAttachment struct {
	EntryUUID string
	Filename  string
	Data      []byte
}

// DBHistoryEntry mirrors the `entry_history` table.
type DBHistoryEntry struct {
	ID                      int64
	EntryUUID               string
	HistoryIndex            int
	IconID                  int64
	CustomIconUUID          string
	ForegroundColor         string
	BackgroundColor         string
	OverrideURL             string
	Tags                    string
	TimesCreated            string
	TimesModified           string
	TimesAccessed           string
	TimesLocationChanged    string
	TimesExpiry             string
	TimesExpires            bool
	TimesUsageCount         int64
	AutoTypeEnabled         bool
	AutoTypeObfuscation     int64
	AutoTypeDefaultSequence string
}

// DBHistoryField mirrors the `entry_history_fields` table.
// EntryUUID and HistoryIndex are used to match fields to their parent history
// row before the database-assigned HistoryID is known.
type DBHistoryField struct {
	EntryUUID    string
	HistoryIndex int
	Key          string
	Value        string
	IsProtected  bool
}

// DBCustomIcon mirrors the `custom_icons` table.
// Note: Name and LastModificationTime are not populated by gokeepasslib in this version.
type DBCustomIcon struct {
	UUID string
	Data []byte
}

// DBCustomDataItem mirrors the `database_custom_data` table.
// Note: LastModificationTime is not populated by gokeepasslib in this version.
type DBCustomDataItem struct {
	Key   string
	Value string
}

// DBDeletedObject mirrors the `deleted_objects` table.
type DBDeletedObject struct {
	UUID         string
	DeletionTime string
}

// =============================================================================
// Change tracking for import diffing
// =============================================================================

// ChangeKind describes what kind of change an item has undergone.
type ChangeKind int

const (
	ChangeAdded    ChangeKind = iota // present in SQLite but not in KeePass
	ChangeModified                   // present in both, but content differs
	ChangeDeleted                    // present in KeePass but not in SQLite
	ChangeMoved                      // parent changed
)

func (k ChangeKind) String() string {
	switch k {
	case ChangeAdded:
		return "added"
	case ChangeModified:
		return "modified"
	case ChangeDeleted:
		return "deleted"
	case ChangeMoved:
		return "moved"
	}
	return "unknown"
}

// FieldDiff describes a single changed field within an entry or group.
type FieldDiff struct {
	Field     string
	OldValue  string
	NewValue  string
	Protected bool // if true, values are not shown
}

// GroupChange describes a change to a group.
type GroupChange struct {
	Kind       ChangeKind
	UUID       string
	Name       string
	OldPath    string // slash-separated path for display
	NewPath    string
	FieldDiffs []FieldDiff
}

// EntryChange describes a change to an entry.
type EntryChange struct {
	Kind       ChangeKind
	UUID       string
	Title      string
	OldPath    string // group path for display
	NewPath    string
	FieldDiffs []FieldDiff
}

// Changes holds all detected differences between KeePass and SQLite content.
type Changes struct {
	GroupChanges []GroupChange
	EntryChanges []EntryChange
}

// HasChanges returns true if there are any changes to apply.
func (c *Changes) HasChanges() bool {
	return len(c.GroupChanges) > 0 || len(c.EntryChanges) > 0
}
