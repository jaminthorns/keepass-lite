package main

import (
	"database/sql"
	"fmt"
	"os"

	_ "modernc.org/sqlite"
)

// openSQLiteDB opens an existing SQLite database file.
func openSQLiteDB(path string) (*sql.DB, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("file not found: %s", path)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec("PRAGMA foreign_keys = ON"); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// createSQLiteDB creates a new SQLite database at path (or truncates existing),
// applies the embedded schema, and returns the open connection.
func createSQLiteDB(path string, schema string) (*sql.DB, error) {
	// Remove existing file so we start clean
	_ = os.Remove(path)

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("applying schema: %w", err)
	}
	return db, nil
}

// writeDBContent writes all DBContent tables into an open SQLite database
// inside a single transaction.
func writeDBContent(db *sql.DB, c *DBContent) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	// metadata
	for k, v := range c.Metadata {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO metadata(key,value) VALUES(?,?)`, k, v); err != nil {
			return fmt.Errorf("metadata %q: %w", k, err)
		}
	}

	// database_custom_data
	for _, item := range c.DatabaseCustomData {
		_, err := tx.Exec(
			`INSERT OR REPLACE INTO database_custom_data(key,value) VALUES(?,?)`,
			item.Key, item.Value,
		)
		if err != nil {
			return fmt.Errorf("database_custom_data %q: %w", item.Key, err)
		}
	}

	// custom_icons
	for _, ci := range c.CustomIcons {
		_, err := tx.Exec(
			`INSERT OR REPLACE INTO custom_icons(uuid,data) VALUES(?,?)`,
			ci.UUID, ci.Data,
		)
		if err != nil {
			return fmt.Errorf("custom_icon %s: %w", ci.UUID, err)
		}
	}

	// groups (insert all, parent references resolved by UUID not rowid)
	for _, g := range c.Groups {
		_, err := tx.Exec(`
			INSERT OR REPLACE INTO groups(
				uuid, parent_uuid, name, notes, icon_id, custom_icon_uuid,
				is_expanded, default_autotype_sequence, enable_autotype, enable_searching,
				last_top_visible_entry, times_created, times_modified, times_accessed,
				times_location_changed, times_expiry, times_expires, times_usage_count, sort_order
			) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			g.UUID, g.ParentUUID, g.Name, g.Notes, g.IconID, nullStr(g.CustomIconUUID),
			boolToInt(g.IsExpanded), g.DefaultAutoTypeSequence, nullBoolToInt(g.EnableAutoType), nullBoolToInt(g.EnableSearching),
			nullStr(g.LastTopVisibleEntry), nullStr(g.TimesCreated), nullStr(g.TimesModified), nullStr(g.TimesAccessed),
			nullStr(g.TimesLocationChanged), nullStr(g.TimesExpiry), boolToInt(g.TimesExpires), g.TimesUsageCount, g.SortOrder,
		)
		if err != nil {
			return fmt.Errorf("group %s: %w", g.UUID, err)
		}
	}

	// group_custom_data
	for _, cd := range c.GroupCustomData {
		_, err := tx.Exec(
			`INSERT OR REPLACE INTO group_custom_data(group_uuid,key,value,last_modification_time) VALUES(?,?,?,?)`,
			cd.GroupUUID, cd.Key, cd.Value, nullStr(cd.LastModificationTime),
		)
		if err != nil {
			return fmt.Errorf("group_custom_data %s/%s: %w", cd.GroupUUID, cd.Key, err)
		}
	}

	// entries
	for _, e := range c.Entries {
		_, err := tx.Exec(`
			INSERT OR REPLACE INTO entries(
				uuid, group_uuid, icon_id, custom_icon_uuid, foreground_color, background_color,
				override_url, tags, times_created, times_modified, times_accessed,
				times_location_changed, times_expiry, times_expires, times_usage_count,
				autotype_enabled, autotype_obfuscation, autotype_default_sequence, sort_order
			) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			e.UUID, e.GroupUUID, e.IconID, nullStr(e.CustomIconUUID), e.ForegroundColor, e.BackgroundColor,
			e.OverrideURL, e.Tags, nullStr(e.TimesCreated), nullStr(e.TimesModified), nullStr(e.TimesAccessed),
			nullStr(e.TimesLocationChanged), nullStr(e.TimesExpiry), boolToInt(e.TimesExpires), e.TimesUsageCount,
			boolToInt(e.AutoTypeEnabled), e.AutoTypeObfuscation, e.AutoTypeDefaultSequence, e.SortOrder,
		)
		if err != nil {
			return fmt.Errorf("entry %s: %w", e.UUID, err)
		}
	}

	// entry_fields
	for _, f := range c.EntryFields {
		_, err := tx.Exec(
			`INSERT OR REPLACE INTO entry_fields(entry_uuid,key,value,is_protected) VALUES(?,?,?,?)`,
			f.EntryUUID, f.Key, f.Value, boolToInt(f.IsProtected),
		)
		if err != nil {
			return fmt.Errorf("entry_field %s/%s: %w", f.EntryUUID, f.Key, err)
		}
	}

	// entry_custom_data
	for _, cd := range c.EntryCustomData {
		_, err := tx.Exec(
			`INSERT OR REPLACE INTO entry_custom_data(entry_uuid,key,value) VALUES(?,?,?)`,
			cd.EntryUUID, cd.Key, cd.Value,
		)
		if err != nil {
			return fmt.Errorf("entry_custom_data %s/%s: %w", cd.EntryUUID, cd.Key, err)
		}
	}

	// autotype_associations
	for _, a := range c.AutoTypeAssocs {
		_, err := tx.Exec(
			`INSERT INTO autotype_associations(entry_uuid,window,sequence) VALUES(?,?,?)`,
			a.EntryUUID, a.Window, a.Sequence,
		)
		if err != nil {
			return fmt.Errorf("autotype_association %s: %w", a.EntryUUID, err)
		}
	}

	// attachments
	for _, att := range c.Attachments {
		_, err := tx.Exec(
			`INSERT INTO attachments(entry_uuid,filename,data) VALUES(?,?,?)`,
			att.EntryUUID, att.Filename, att.Data,
		)
		if err != nil {
			return fmt.Errorf("attachment %s/%s: %w", att.EntryUUID, att.Filename, err)
		}
	}

	// entry_history — index fields by (entryUUID, historyIndex) so we can look
	// them up after inserting each history row and getting its auto-generated id.
	histFieldMap := make(map[string][]DBHistoryField, len(c.HistoryFields))
	for _, hf := range c.HistoryFields {
		k := hf.EntryUUID + ":" + fmt.Sprintf("%d", hf.HistoryIndex)
		histFieldMap[k] = append(histFieldMap[k], hf)
	}

	for _, he := range c.EntryHistory {
		res, err := tx.Exec(`
			INSERT INTO entry_history(
				entry_uuid, history_index, icon_id, custom_icon_uuid,
				foreground_color, background_color, override_url, tags,
				times_created, times_modified, times_accessed, times_location_changed,
				times_expiry, times_expires, times_usage_count,
				autotype_enabled, autotype_obfuscation, autotype_default_sequence
			) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			he.EntryUUID, he.HistoryIndex, he.IconID, nullStr(he.CustomIconUUID),
			he.ForegroundColor, he.BackgroundColor, he.OverrideURL, he.Tags,
			nullStr(he.TimesCreated), nullStr(he.TimesModified), nullStr(he.TimesAccessed),
			nullStr(he.TimesLocationChanged), nullStr(he.TimesExpiry),
			boolToInt(he.TimesExpires), he.TimesUsageCount,
			boolToInt(he.AutoTypeEnabled), he.AutoTypeObfuscation, he.AutoTypeDefaultSequence,
		)
		if err != nil {
			return fmt.Errorf("entry_history %s[%d]: %w", he.EntryUUID, he.HistoryIndex, err)
		}
		histID, _ := res.LastInsertId()

		k := he.EntryUUID + ":" + fmt.Sprintf("%d", he.HistoryIndex)
		for _, hf := range histFieldMap[k] {
			_, err := tx.Exec(
				`INSERT INTO entry_history_fields(history_id,key,value,is_protected) VALUES(?,?,?,?)`,
				histID, hf.Key, hf.Value, boolToInt(hf.IsProtected),
			)
			if err != nil {
				return fmt.Errorf("entry_history_field for history %d/%s: %w", histID, hf.Key, err)
			}
		}
	}

	// deleted_objects
	for _, del := range c.DeletedObjects {
		_, err := tx.Exec(
			`INSERT OR REPLACE INTO deleted_objects(uuid,deletion_time) VALUES(?,?)`,
			del.UUID, nullStr(del.DeletionTime),
		)
		if err != nil {
			return fmt.Errorf("deleted_object %s: %w", del.UUID, err)
		}
	}

	return tx.Commit()
}

// readDBContent reads all tables from an SQLite database into a DBContent struct.
func readDBContent(db *sql.DB) (*DBContent, error) {
	c := &DBContent{
		Metadata: make(map[string]string),
	}

	// metadata
	rows, err := db.Query(`SELECT key, value FROM metadata`)
	if err != nil {
		return nil, fmt.Errorf("reading metadata: %w", err)
	}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			rows.Close()
			return nil, err
		}
		c.Metadata[k] = v
	}
	rows.Close()

	// database_custom_data
	rows, err = db.Query(`SELECT key, value FROM database_custom_data`)
	if err != nil {
		return nil, fmt.Errorf("reading database_custom_data: %w", err)
	}
	for rows.Next() {
		var item DBCustomDataItem
		if err := rows.Scan(&item.Key, &item.Value); err != nil {
			rows.Close()
			return nil, err
		}
		c.DatabaseCustomData = append(c.DatabaseCustomData, item)
	}
	rows.Close()

	// custom_icons
	rows, err = db.Query(`SELECT uuid, data FROM custom_icons`)
	if err != nil {
		return nil, fmt.Errorf("reading custom_icons: %w", err)
	}
	for rows.Next() {
		var ci DBCustomIcon
		if err := rows.Scan(&ci.UUID, &ci.Data); err != nil {
			rows.Close()
			return nil, err
		}
		c.CustomIcons = append(c.CustomIcons, ci)
	}
	rows.Close()

	// groups
	rows, err = db.Query(`
		SELECT uuid, parent_uuid, name, notes, icon_id, custom_icon_uuid,
		       is_expanded, default_autotype_sequence, enable_autotype, enable_searching,
		       last_top_visible_entry, times_created, times_modified, times_accessed,
		       times_location_changed, times_expiry, times_expires, times_usage_count, sort_order
		FROM groups`)
	if err != nil {
		return nil, fmt.Errorf("reading groups: %w", err)
	}
	for rows.Next() {
		var g DBGroup
		var customIconUUID, lastTop sql.NullString
		var enableAT, enableSearch sql.NullInt64
		var tCreated, tModified, tAccessed, tLocChanged, tExpiry sql.NullString
		err := rows.Scan(
			&g.UUID, &g.ParentUUID, &g.Name, &g.Notes, &g.IconID, &customIconUUID,
			&g.IsExpanded, &g.DefaultAutoTypeSequence, &enableAT, &enableSearch,
			&lastTop, &tCreated, &tModified, &tAccessed,
			&tLocChanged, &tExpiry, &g.TimesExpires, &g.TimesUsageCount, &g.SortOrder,
		)
		if err != nil {
			rows.Close()
			return nil, err
		}
		g.CustomIconUUID = customIconUUID.String
		g.LastTopVisibleEntry = lastTop.String
		g.TimesCreated = tCreated.String
		g.TimesModified = tModified.String
		g.TimesAccessed = tAccessed.String
		g.TimesLocationChanged = tLocChanged.String
		g.TimesExpiry = tExpiry.String
		if enableAT.Valid {
			b := enableAT.Int64 != 0
			g.EnableAutoType = &b
		}
		if enableSearch.Valid {
			b := enableSearch.Int64 != 0
			g.EnableSearching = &b
		}
		c.Groups = append(c.Groups, g)
	}
	rows.Close()

	// group_custom_data
	rows, err = db.Query(`SELECT group_uuid, key, value, last_modification_time FROM group_custom_data`)
	if err != nil {
		return nil, fmt.Errorf("reading group_custom_data: %w", err)
	}
	for rows.Next() {
		var cd DBGroupCustomData
		var lmt sql.NullString
		if err := rows.Scan(&cd.GroupUUID, &cd.Key, &cd.Value, &lmt); err != nil {
			rows.Close()
			return nil, err
		}
		cd.LastModificationTime = lmt.String
		c.GroupCustomData = append(c.GroupCustomData, cd)
	}
	rows.Close()

	// entries
	rows, err = db.Query(`
		SELECT uuid, group_uuid, icon_id, custom_icon_uuid, foreground_color, background_color,
		       override_url, tags, times_created, times_modified, times_accessed,
		       times_location_changed, times_expiry, times_expires, times_usage_count,
		       autotype_enabled, autotype_obfuscation, autotype_default_sequence, sort_order
		FROM entries`)
	if err != nil {
		return nil, fmt.Errorf("reading entries: %w", err)
	}
	for rows.Next() {
		var e DBEntry
		var customIconUUID sql.NullString
		var tCreated, tModified, tAccessed, tLocChanged, tExpiry sql.NullString
		err := rows.Scan(
			&e.UUID, &e.GroupUUID, &e.IconID, &customIconUUID, &e.ForegroundColor, &e.BackgroundColor,
			&e.OverrideURL, &e.Tags, &tCreated, &tModified, &tAccessed,
			&tLocChanged, &tExpiry, &e.TimesExpires, &e.TimesUsageCount,
			&e.AutoTypeEnabled, &e.AutoTypeObfuscation, &e.AutoTypeDefaultSequence, &e.SortOrder,
		)
		if err != nil {
			rows.Close()
			return nil, err
		}
		e.CustomIconUUID = customIconUUID.String
		e.TimesCreated = tCreated.String
		e.TimesModified = tModified.String
		e.TimesAccessed = tAccessed.String
		e.TimesLocationChanged = tLocChanged.String
		e.TimesExpiry = tExpiry.String
		c.Entries = append(c.Entries, e)
	}
	rows.Close()

	// entry_fields
	rows, err = db.Query(`SELECT entry_uuid, key, value, is_protected FROM entry_fields`)
	if err != nil {
		return nil, fmt.Errorf("reading entry_fields: %w", err)
	}
	for rows.Next() {
		var f DBEntryField
		var isProtected int
		if err := rows.Scan(&f.EntryUUID, &f.Key, &f.Value, &isProtected); err != nil {
			rows.Close()
			return nil, err
		}
		f.IsProtected = isProtected != 0
		c.EntryFields = append(c.EntryFields, f)
	}
	rows.Close()

	// entry_custom_data
	rows, err = db.Query(`SELECT entry_uuid, key, value FROM entry_custom_data`)
	if err != nil {
		return nil, fmt.Errorf("reading entry_custom_data: %w", err)
	}
	for rows.Next() {
		var cd DBEntryCustomData
		if err := rows.Scan(&cd.EntryUUID, &cd.Key, &cd.Value); err != nil {
			rows.Close()
			return nil, err
		}
		c.EntryCustomData = append(c.EntryCustomData, cd)
	}
	rows.Close()

	// autotype_associations
	rows, err = db.Query(`SELECT entry_uuid, window, sequence FROM autotype_associations`)
	if err != nil {
		return nil, fmt.Errorf("reading autotype_associations: %w", err)
	}
	for rows.Next() {
		var a DBAutoTypeAssoc
		if err := rows.Scan(&a.EntryUUID, &a.Window, &a.Sequence); err != nil {
			rows.Close()
			return nil, err
		}
		c.AutoTypeAssocs = append(c.AutoTypeAssocs, a)
	}
	rows.Close()

	// attachments
	rows, err = db.Query(`SELECT entry_uuid, filename, data FROM attachments`)
	if err != nil {
		return nil, fmt.Errorf("reading attachments: %w", err)
	}
	for rows.Next() {
		var att DBAttachment
		if err := rows.Scan(&att.EntryUUID, &att.Filename, &att.Data); err != nil {
			rows.Close()
			return nil, err
		}
		c.Attachments = append(c.Attachments, att)
	}
	rows.Close()

	// deleted_objects
	rows, err = db.Query(`SELECT uuid, deletion_time FROM deleted_objects`)
	if err != nil {
		return nil, fmt.Errorf("reading deleted_objects: %w", err)
	}
	for rows.Next() {
		var del DBDeletedObject
		var dt sql.NullString
		if err := rows.Scan(&del.UUID, &dt); err != nil {
			rows.Close()
			return nil, err
		}
		del.DeletionTime = dt.String
		c.DeletedObjects = append(c.DeletedObjects, del)
	}
	rows.Close()

	return c, nil
}

// =============================================================================
// SQL helper functions
// =============================================================================

// nullStr converts an empty string to nil (SQL NULL) and non-empty to the value.
func nullStr(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

// boolToInt converts a bool to 0 or 1.
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// nullBoolToInt converts a *bool to nil (SQL NULL) or 0/1.
func nullBoolToInt(b *bool) interface{} {
	if b == nil {
		return nil
	}
	if *b {
		return 1
	}
	return 0
}
