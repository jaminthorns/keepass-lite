package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

// openKeePass opens a KeePass database file, decrypts it with the provided
// password, and unlocks all protected entry fields (e.g. passwords).
func openKeePass(path, password string) (*gokeepasslib.Database, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening file: %w", err)
	}
	defer f.Close()

	db := gokeepasslib.NewDatabase()
	db.Credentials = gokeepasslib.NewPasswordCredentials(password)

	if err := gokeepasslib.NewDecoder(f).Decode(db); err != nil {
		return nil, fmt.Errorf("decoding database: %w", err)
	}
	if err := db.UnlockProtectedEntries(); err != nil {
		return nil, fmt.Errorf("unlocking protected entries: %w", err)
	}
	return db, nil
}

// saveKeePass locks all protected entry fields and writes the database to disk,
// overwriting the file at path.
func saveKeePass(db *gokeepasslib.Database, path string) error {
	if err := db.LockProtectedEntries(); err != nil {
		return fmt.Errorf("locking protected entries: %w", err)
	}

	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("creating file: %w", err)
	}
	defer f.Close()

	if err := gokeepasslib.NewEncoder(f).Encode(db); err != nil {
		return fmt.Errorf("encoding database: %w", err)
	}
	return nil
}

// kpToDBContent converts an open (unlocked) KeePass database into the flat
// DBContent representation used by the SQLite layer.
func kpToDBContent(db *gokeepasslib.Database) *DBContent {
	c := &DBContent{
		Metadata: make(map[string]string),
	}

	meta := db.Content.Meta
	c.Metadata["generator"] = meta.Generator
	c.Metadata["database_name"] = meta.DatabaseName
	c.Metadata["database_description"] = meta.DatabaseDescription
	c.Metadata["default_username"] = meta.DefaultUserName
	c.Metadata["maintenance_history_days"] = fmt.Sprintf("%d", meta.MaintenanceHistoryDays)
	c.Metadata["color"] = meta.Color
	c.Metadata["recycle_bin_enabled"] = boolToStr(meta.RecycleBinEnabled.Bool)
	c.Metadata["recycle_bin_uuid"] = formatUUID(meta.RecycleBinUUID)
	c.Metadata["history_max_items"] = fmt.Sprintf("%d", meta.HistoryMaxItems)
	c.Metadata["history_max_size"] = fmt.Sprintf("%d", meta.HistoryMaxSize)

	// Database custom data ([]CustomData — Key+Value only, no timestamps in this library version)
	for _, item := range meta.CustomData {
		c.DatabaseCustomData = append(c.DatabaseCustomData, DBCustomDataItem{
			Key:   item.Key,
			Value: item.Value,
		})
	}

	// Custom icons — Data field is a base64-encoded PNG string; decode to raw bytes for SQLite.
	for _, icon := range meta.CustomIcons {
		raw, err := base64.StdEncoding.DecodeString(icon.Data)
		if err != nil {
			// If decoding fails keep the raw bytes of the string as a fallback
			raw = []byte(icon.Data)
		}
		c.CustomIcons = append(c.CustomIcons, DBCustomIcon{
			UUID: formatUUID(icon.UUID),
			Data: raw,
		})
	}

	// Deleted objects
	if db.Content.Root != nil {
		for _, del := range db.Content.Root.DeletedObjects {
			c.DeletedObjects = append(c.DeletedObjects, DBDeletedObject{
				UUID:         formatUUID(del.UUID),
				DeletionTime: timeWrapperToStr(del.DeletionTime),
			})
		}

		// Walk the group tree starting from the root group.
		if len(db.Content.Root.Groups) > 0 {
			walkGroup(db, &db.Content.Root.Groups[0], "", 0, c)
		}
	}

	return c
}

// walkGroup recursively walks a KeePass group tree, appending to DBContent.
func walkGroup(db *gokeepasslib.Database, group *gokeepasslib.Group, parentUUID string, sortOrder int, c *DBContent) {
	uuid := formatUUID(group.UUID)

	dbGroup := DBGroup{
		UUID:                    uuid,
		ParentUUID:              parentUUID,
		Name:                    group.Name,
		Notes:                   group.Notes,
		IconID:                  group.IconID,
		CustomIconUUID:          formatUUID(group.CustomIconUUID),
		IsExpanded:              group.IsExpanded.Bool,
		DefaultAutoTypeSequence: group.DefaultAutoTypeSequence,
		// LastTopVisibleEntry is an opaque base64 UUID string in gokeepasslib — store as-is.
		LastTopVisibleEntry:  group.LastTopVisibleEntry,
		TimesCreated:         timeWrapperToStr(group.Times.CreationTime),
		TimesModified:        timeWrapperToStr(group.Times.LastModificationTime),
		TimesAccessed:        timeWrapperToStr(group.Times.LastAccessTime),
		TimesLocationChanged: timeWrapperToStr(group.Times.LocationChanged),
		TimesExpiry:          timeWrapperToStr(group.Times.ExpiryTime),
		TimesExpires:         group.Times.Expires.Bool,
		TimesUsageCount:      group.Times.UsageCount,
		SortOrder:            sortOrder,
	}

	// NullableBoolWrapper: Valid=false means "inherit from parent"
	if group.EnableAutoType.Valid {
		b := group.EnableAutoType.Bool
		dbGroup.EnableAutoType = &b
	}
	if group.EnableSearching.Valid {
		b := group.EnableSearching.Bool
		dbGroup.EnableSearching = &b
	}

	c.Groups = append(c.Groups, dbGroup)

	// Note: gokeepasslib does not expose group-level CustomData in this version.
	// GroupCustomData rows are preserved if written by a third-party tool, but
	// will not be populated from KeePass here.

	// Entries within this group
	for i := range group.Entries {
		walkEntry(db, &group.Entries[i], uuid, i, c)
	}

	// Recurse into child groups
	for i := range group.Groups {
		walkGroup(db, &group.Groups[i], uuid, i, c)
	}
}

// walkEntry converts a KeePass entry and appends all related rows to DBContent.
func walkEntry(db *gokeepasslib.Database, entry *gokeepasslib.Entry, groupUUID string, sortOrder int, c *DBContent) {
	uuid := formatUUID(entry.UUID)

	dbEntry := DBEntry{
		UUID:                    uuid,
		GroupUUID:               groupUUID,
		IconID:                  entry.IconID,
		CustomIconUUID:          formatUUID(entry.CustomIconUUID),
		ForegroundColor:         entry.ForegroundColor,
		BackgroundColor:         entry.BackgroundColor,
		OverrideURL:             entry.OverrideURL,
		Tags:                    entry.Tags,
		TimesCreated:            timeWrapperToStr(entry.Times.CreationTime),
		TimesModified:           timeWrapperToStr(entry.Times.LastModificationTime),
		TimesAccessed:           timeWrapperToStr(entry.Times.LastAccessTime),
		TimesLocationChanged:    timeWrapperToStr(entry.Times.LocationChanged),
		TimesExpiry:             timeWrapperToStr(entry.Times.ExpiryTime),
		TimesExpires:            entry.Times.Expires.Bool,
		TimesUsageCount:         entry.Times.UsageCount,
		AutoTypeEnabled:         entry.AutoType.Enabled.Bool,
		AutoTypeObfuscation:     entry.AutoType.DataTransferObfuscation,
		AutoTypeDefaultSequence: entry.AutoType.DefaultSequence,
		SortOrder:               sortOrder,
	}
	c.Entries = append(c.Entries, dbEntry)

	// Entry fields (Title, UserName, Password, URL, Notes, custom fields)
	for _, v := range entry.Values {
		c.EntryFields = append(c.EntryFields, DBEntryField{
			EntryUUID:   uuid,
			Key:         v.Key,
			Value:       v.Value.Content,
			IsProtected: v.Value.Protected.Bool,
		})
	}

	// Entry custom data ([]CustomData — Key+Value only in this library version)
	for _, cd := range entry.CustomData {
		c.EntryCustomData = append(c.EntryCustomData, DBEntryCustomData{
			EntryUUID: uuid,
			Key:       cd.Key,
			Value:     cd.Value,
		})
	}

	// Auto-type associations
	for _, assoc := range entry.AutoType.Associations {
		c.AutoTypeAssocs = append(c.AutoTypeAssocs, DBAutoTypeAssoc{
			EntryUUID: uuid,
			Window:    assoc.Window,
			Sequence:  assoc.KeystrokeSequence,
		})
	}

	// Binary attachments — use the library's Find method, then GetContentBytes for raw bytes.
	for _, binRef := range entry.Binaries {
		bin := binRef.Find(db)
		if bin == nil {
			continue
		}
		data, err := bin.GetContentBytes()
		if err != nil {
			continue
		}
		c.Attachments = append(c.Attachments, DBAttachment{
			EntryUUID: uuid,
			Filename:  binRef.Name,
			Data:      data,
		})
	}

	// Entry history
	if len(entry.Histories) > 0 {
		for idx, histEntry := range entry.Histories[0].Entries {
			he := DBHistoryEntry{
				EntryUUID:               uuid,
				HistoryIndex:            idx,
				IconID:                  histEntry.IconID,
				CustomIconUUID:          formatUUID(histEntry.CustomIconUUID),
				ForegroundColor:         histEntry.ForegroundColor,
				BackgroundColor:         histEntry.BackgroundColor,
				OverrideURL:             histEntry.OverrideURL,
				Tags:                    histEntry.Tags,
				TimesCreated:            timeWrapperToStr(histEntry.Times.CreationTime),
				TimesModified:           timeWrapperToStr(histEntry.Times.LastModificationTime),
				TimesAccessed:           timeWrapperToStr(histEntry.Times.LastAccessTime),
				TimesLocationChanged:    timeWrapperToStr(histEntry.Times.LocationChanged),
				TimesExpiry:             timeWrapperToStr(histEntry.Times.ExpiryTime),
				TimesExpires:            histEntry.Times.Expires.Bool,
				TimesUsageCount:         histEntry.Times.UsageCount,
				AutoTypeEnabled:         histEntry.AutoType.Enabled.Bool,
				AutoTypeObfuscation:     histEntry.AutoType.DataTransferObfuscation,
				AutoTypeDefaultSequence: histEntry.AutoType.DefaultSequence,
			}
			c.EntryHistory = append(c.EntryHistory, he)
				for _, v := range histEntry.Values {
				c.HistoryFields = append(c.HistoryFields, DBHistoryField{
					EntryUUID:    uuid,
					HistoryIndex: idx,
					Key:          v.Key,
					Value:        v.Value.Content,
					IsProtected:  v.Value.Protected.Bool,
				})
			}
		}
	}
}

// dbContentToKP replaces the content of an existing KeePass database with data
// from a DBContent (read from SQLite). Encryption credentials and file format
// settings are preserved from the original db object.
func dbContentToKP(db *gokeepasslib.Database, content *DBContent) error {
	meta := db.Content.Meta

	// Update user-editable metadata fields.
	if v, ok := content.Metadata["database_name"]; ok {
		meta.DatabaseName = v
	}
	if v, ok := content.Metadata["database_description"]; ok {
		meta.DatabaseDescription = v
	}
	if v, ok := content.Metadata["default_username"]; ok {
		meta.DefaultUserName = v
	}
	if v, ok := content.Metadata["color"]; ok {
		meta.Color = v
	}
	if v, ok := content.Metadata["recycle_bin_enabled"]; ok {
		meta.RecycleBinEnabled = w.BoolWrapper{Bool: v == "1"}
	}

	// Custom icons — encode raw bytes back to base64 for gokeepasslib.
	meta.CustomIcons = make([]gokeepasslib.CustomIcon, 0, len(content.CustomIcons))
	for _, ci := range content.CustomIcons {
		uuid, err := parseUUID(ci.UUID)
		if err != nil {
			return fmt.Errorf("invalid custom icon UUID %q: %w", ci.UUID, err)
		}
		meta.CustomIcons = append(meta.CustomIcons, gokeepasslib.CustomIcon{
			UUID: uuid,
			Data: base64.StdEncoding.EncodeToString(ci.Data),
		})
	}

	// Database custom data.
	meta.CustomData = make([]gokeepasslib.CustomData, 0, len(content.DatabaseCustomData))
	for _, item := range content.DatabaseCustomData {
		meta.CustomData = append(meta.CustomData, gokeepasslib.CustomData{
			Key:   item.Key,
			Value: item.Value,
		})
	}

	// Reset the binary pool — db.AddBinary handles KDBX3 vs KDBX4 routing.
	if db.Content.InnerHeader != nil {
		db.Content.InnerHeader.Binaries = gokeepasslib.Binaries{}
	} else {
		meta.Binaries = gokeepasslib.Binaries{}
	}

	// Build lookup indexes from DBContent slices.
	fieldsByEntry := make(map[string][]DBEntryField)
	for _, f := range content.EntryFields {
		fieldsByEntry[f.EntryUUID] = append(fieldsByEntry[f.EntryUUID], f)
	}

	customDataByEntry := make(map[string][]DBEntryCustomData)
	for _, cd := range content.EntryCustomData {
		customDataByEntry[cd.EntryUUID] = append(customDataByEntry[cd.EntryUUID], cd)
	}

	assocsByEntry := make(map[string][]DBAutoTypeAssoc)
	for _, a := range content.AutoTypeAssocs {
		assocsByEntry[a.EntryUUID] = append(assocsByEntry[a.EntryUUID], a)
	}

	attachByEntry := make(map[string][]DBAttachment)
	for _, att := range content.Attachments {
		attachByEntry[att.EntryUUID] = append(attachByEntry[att.EntryUUID], att)
	}

	// Index entries by group UUID, sorted by sort_order.
	entriesByGroup := make(map[string][]DBEntry)
	for _, e := range content.Entries {
		entriesByGroup[e.GroupUUID] = append(entriesByGroup[e.GroupUUID], e)
	}
	for key := range entriesByGroup {
		sortDBEntries(entriesByGroup[key])
	}

	// Build child group index, sorted by sort_order.
	childGroups := make(map[string][]DBGroup)
	for _, g := range content.Groups {
		if g.ParentUUID != "" {
			childGroups[g.ParentUUID] = append(childGroups[g.ParentUUID], g)
		}
	}
	for key := range childGroups {
		sortDBGroups(childGroups[key])
	}

	// Find the single root group (ParentUUID == "").
	var rootGroup *DBGroup
	for i := range content.Groups {
		if content.Groups[i].ParentUUID == "" {
			rootGroup = &content.Groups[i]
			break
		}
	}
	if rootGroup == nil {
		return fmt.Errorf("no root group found in SQLite (parent_uuid = '')")
	}

	builtRoot, err := buildKPGroup(
		*rootGroup, childGroups, entriesByGroup,
		fieldsByEntry, customDataByEntry, assocsByEntry, attachByEntry,
		db,
	)
	if err != nil {
		return err
	}

	db.Content.Root.Groups = []gokeepasslib.Group{builtRoot}

	// Apply deleted objects.
	db.Content.Root.DeletedObjects = make([]gokeepasslib.DeletedObjectData, 0, len(content.DeletedObjects))
	for _, del := range content.DeletedObjects {
		uuid, err := parseUUID(del.UUID)
		if err != nil {
			continue
		}
		db.Content.Root.DeletedObjects = append(db.Content.Root.DeletedObjects, gokeepasslib.DeletedObjectData{
			UUID:         uuid,
			DeletionTime: strToTimeWrapper(del.DeletionTime),
		})
	}

	return nil
}

// buildKPGroup recursively constructs a gokeepasslib.Group from DBContent data.
func buildKPGroup(
	g DBGroup,
	childGroups map[string][]DBGroup,
	entriesByGroup map[string][]DBEntry,
	fieldsByEntry map[string][]DBEntryField,
	customDataByEntry map[string][]DBEntryCustomData,
	assocsByEntry map[string][]DBAutoTypeAssoc,
	attachByEntry map[string][]DBAttachment,
	db *gokeepasslib.Database,
) (gokeepasslib.Group, error) {
	uuid, err := parseUUID(g.UUID)
	if err != nil {
		return gokeepasslib.Group{}, fmt.Errorf("invalid group UUID %q: %w", g.UUID, err)
	}
	customIconUUID, _ := parseUUID(g.CustomIconUUID)

	group := gokeepasslib.Group{
		UUID:                    uuid,
		Name:                    g.Name,
		Notes:                   g.Notes,
		IconID:                  g.IconID,
		CustomIconUUID:          customIconUUID,
		IsExpanded:              w.BoolWrapper{Bool: g.IsExpanded},
		DefaultAutoTypeSequence: g.DefaultAutoTypeSequence,
		// LastTopVisibleEntry is an opaque string — store and restore as-is.
		LastTopVisibleEntry: g.LastTopVisibleEntry,
		Times:               buildTimeData(g.TimesCreated, g.TimesModified, g.TimesAccessed, g.TimesLocationChanged, g.TimesExpiry, g.TimesExpires, g.TimesUsageCount),
	}

	// NullableBoolWrapper: nil pointer means "inherit" (Valid=false)
	if g.EnableAutoType != nil {
		group.EnableAutoType = w.NullableBoolWrapper{Valid: true, Bool: *g.EnableAutoType}
	}
	if g.EnableSearching != nil {
		group.EnableSearching = w.NullableBoolWrapper{Valid: true, Bool: *g.EnableSearching}
	}

	// Entries in this group
	for _, e := range entriesByGroup[g.UUID] {
		entry, err := buildKPEntry(e, fieldsByEntry, customDataByEntry, assocsByEntry, attachByEntry, db)
		if err != nil {
			return gokeepasslib.Group{}, fmt.Errorf("building entry %s: %w", e.UUID, err)
		}
		group.Entries = append(group.Entries, entry)
	}

	// Recurse into child groups
	for _, child := range childGroups[g.UUID] {
		childGroup, err := buildKPGroup(child, childGroups, entriesByGroup, fieldsByEntry, customDataByEntry, assocsByEntry, attachByEntry, db)
		if err != nil {
			return gokeepasslib.Group{}, err
		}
		group.Groups = append(group.Groups, childGroup)
	}

	return group, nil
}

// buildKPEntry constructs a gokeepasslib.Entry from DBContent data.
func buildKPEntry(
	e DBEntry,
	fieldsByEntry map[string][]DBEntryField,
	customDataByEntry map[string][]DBEntryCustomData,
	assocsByEntry map[string][]DBAutoTypeAssoc,
	attachByEntry map[string][]DBAttachment,
	db *gokeepasslib.Database,
) (gokeepasslib.Entry, error) {
	uuid, err := parseUUID(e.UUID)
	if err != nil {
		return gokeepasslib.Entry{}, fmt.Errorf("invalid entry UUID %q: %w", e.UUID, err)
	}
	customIconUUID, _ := parseUUID(e.CustomIconUUID)

	entry := gokeepasslib.Entry{
		UUID:            uuid,
		IconID:          e.IconID,
		CustomIconUUID:  customIconUUID,
		ForegroundColor: e.ForegroundColor,
		BackgroundColor: e.BackgroundColor,
		OverrideURL:     e.OverrideURL,
		Tags:            e.Tags,
		Times:           buildTimeData(e.TimesCreated, e.TimesModified, e.TimesAccessed, e.TimesLocationChanged, e.TimesExpiry, e.TimesExpires, e.TimesUsageCount),
		AutoType: gokeepasslib.AutoTypeData{
			Enabled:                 w.BoolWrapper{Bool: e.AutoTypeEnabled},
			DataTransferObfuscation: e.AutoTypeObfuscation,
			DefaultSequence:         e.AutoTypeDefaultSequence,
		},
	}

	// Fields
	for _, f := range fieldsByEntry[e.UUID] {
		entry.Values = append(entry.Values, gokeepasslib.ValueData{
			Key: f.Key,
			Value: gokeepasslib.V{
				Content:   f.Value,
				Protected: w.BoolWrapper{Bool: f.IsProtected},
			},
		})
	}

	// Custom data
	for _, cd := range customDataByEntry[e.UUID] {
		entry.CustomData = append(entry.CustomData, gokeepasslib.CustomData{
			Key:   cd.Key,
			Value: cd.Value,
		})
	}

	// Auto-type associations
	for _, assoc := range assocsByEntry[e.UUID] {
		entry.AutoType.Associations = append(entry.AutoType.Associations, gokeepasslib.AutoTypeAssociation{
			Window:            assoc.Window,
			KeystrokeSequence: assoc.Sequence,
		})
	}

	// Attachments — use db.AddBinary (handles KDBX3 vs KDBX4) then create reference.
	for _, att := range attachByEntry[e.UUID] {
		bin := db.AddBinary(att.Data)
		entry.Binaries = append(entry.Binaries, bin.CreateReference(att.Filename))
	}

	return entry, nil
}

// =============================================================================
// Helper functions
// =============================================================================

// formatUUID converts a [16]byte KeePass UUID to 8-4-4-4-12 hex string.
// Zero UUIDs are returned as empty string.
func formatUUID(u gokeepasslib.UUID) string {
	var zero gokeepasslib.UUID
	if u == zero {
		return ""
	}
	h := hex.EncodeToString(u[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// parseUUID parses an 8-4-4-4-12 hex string into a [16]byte KeePass UUID.
// Empty string returns a zero UUID without error.
func parseUUID(s string) (gokeepasslib.UUID, error) {
	if s == "" {
		return gokeepasslib.UUID{}, nil
	}
	clean := strings.ReplaceAll(s, "-", "")
	b, err := hex.DecodeString(clean)
	if err != nil {
		return gokeepasslib.UUID{}, fmt.Errorf("hex decode: %w", err)
	}
	if len(b) != 16 {
		return gokeepasslib.UUID{}, fmt.Errorf("expected 16 bytes, got %d", len(b))
	}
	var u gokeepasslib.UUID
	copy(u[:], b)
	return u, nil
}

// timeWrapperToStr formats a *w.TimeWrapper as RFC3339 UTC string.
// Returns empty string for nil or zero time.
func timeWrapperToStr(t *w.TimeWrapper) string {
	if t == nil || t.Time.IsZero() {
		return ""
	}
	return t.Time.UTC().Format(time.RFC3339)
}

// strToTimeWrapper parses an RFC3339 string into a *w.TimeWrapper.
// Returns nil for empty string.
func strToTimeWrapper(s string) *w.TimeWrapper {
	if s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil
	}
	return &w.TimeWrapper{Time: t, Formatted: true}
}

// boolToStr converts a bool to "1" or "0".
func boolToStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// buildTimeData constructs a gokeepasslib.TimeData from string components.
func buildTimeData(created, modified, accessed, locationChanged, expiry string, expires bool, usageCount int64) gokeepasslib.TimeData {
	return gokeepasslib.TimeData{
		CreationTime:         strToTimeWrapper(created),
		LastModificationTime: strToTimeWrapper(modified),
		LastAccessTime:       strToTimeWrapper(accessed),
		LocationChanged:      strToTimeWrapper(locationChanged),
		ExpiryTime:           strToTimeWrapper(expiry),
		Expires:              w.BoolWrapper{Bool: expires},
		UsageCount:           usageCount,
	}
}

// sortDBGroups sorts groups by SortOrder ascending (insertion sort, stable).
func sortDBGroups(groups []DBGroup) {
	for i := 1; i < len(groups); i++ {
		for j := i; j > 0 && groups[j].SortOrder < groups[j-1].SortOrder; j-- {
			groups[j], groups[j-1] = groups[j-1], groups[j]
		}
	}
}

// sortDBEntries sorts entries by SortOrder ascending (insertion sort, stable).
func sortDBEntries(entries []DBEntry) {
	for i := 1; i < len(entries); i++ {
		for j := i; j > 0 && entries[j].SortOrder < entries[j-1].SortOrder; j-- {
			entries[j], entries[j-1] = entries[j-1], entries[j]
		}
	}
}
