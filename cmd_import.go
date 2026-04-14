package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
)

func runImport(args []string) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	sqlitePath := fs.String("sqlite-path", "", "path to SQLite file to import from (required)")
	dryRun := fs.Bool("dry-run", false, "print changes without modifying the KeePassXC database")
	deleteSQLite := fs.Bool("delete-sqlite", false, "delete the SQLite file after a successful import (no prompt)")
	noDeleteSQLite := fs.Bool("no-delete-sqlite", false, "keep the SQLite file after import (no prompt)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: keepass-lite import [--dry-run] [--delete-sqlite|--no-delete-sqlite] --sqlite-path=PATH <KDBX_FILE>")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return fmt.Errorf("expected exactly one positional argument: path to .kdbx file")
	}
	if *sqlitePath == "" {
		return fmt.Errorf("--sqlite-path is required")
	}
	if *deleteSQLite && *noDeleteSQLite {
		return fmt.Errorf("--delete-sqlite and --no-delete-sqlite are mutually exclusive")
	}

	kdbxPath := fs.Arg(0)

	// Prompt for KeePass master password
	password, err := promptPassword("Enter KeePass master password: ")
	if err != nil {
		return fmt.Errorf("reading password: %w", err)
	}

	// Open and decrypt the KeePass database
	fmt.Fprintf(os.Stderr, "Opening %s...\n", kdbxPath)
	kpDB, err := openKeePass(kdbxPath, password)
	if err != nil {
		return fmt.Errorf("opening KeePass database: %w", err)
	}

	// Convert current KeePass content to flat representation
	fmt.Fprintln(os.Stderr, "Reading current database...")
	originalContent := kpToDBContent(kpDB)

	// Read the SQLite content
	fmt.Fprintf(os.Stderr, "Reading %s...\n", *sqlitePath)
	sqlDB, err := openSQLiteDB(*sqlitePath)
	if err != nil {
		return fmt.Errorf("opening SQLite database: %w", err)
	}
	defer sqlDB.Close()

	newContent, err := readDBContent(sqlDB)
	if err != nil {
		return fmt.Errorf("reading SQLite content: %w", err)
	}

	// Compute diff
	changes := computeChanges(originalContent, newContent)

	// Display changes
	printChanges(changes, kdbxPath)

	if !changes.HasChanges() {
		fmt.Fprintln(os.Stderr, "No changes detected.")
		return nil
	}

	if *dryRun {
		fmt.Fprintln(os.Stderr, "\n[dry-run] No changes were written.")
		return nil
	}

	// Confirm before applying
	ok, err := confirmPrompt(fmt.Sprintf("\nApply %d group change(s) and %d entry change(s) to %s?",
		len(changes.GroupChanges), len(changes.EntryChanges), kdbxPath))
	if err != nil {
		return err
	}
	if !ok {
		fmt.Fprintln(os.Stderr, "Aborted.")
		return nil
	}

	// Apply changes: replace KeePass content with SQLite content
	fmt.Fprintln(os.Stderr, "Applying changes...")
	if err := dbContentToKP(kpDB, newContent); err != nil {
		return fmt.Errorf("building updated database: %w", err)
	}

	// Save
	fmt.Fprintf(os.Stderr, "Saving %s...\n", kdbxPath)
	if err := saveKeePass(kpDB, kdbxPath); err != nil {
		return fmt.Errorf("saving KeePass database: %w", err)
	}
	fmt.Fprintln(os.Stderr, "Import complete.")

	// Handle SQLite file deletion
	sqlDB.Close()
	if *deleteSQLite {
		if err := os.Remove(*sqlitePath); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: could not delete %s: %v\n", *sqlitePath, err)
		} else {
			fmt.Fprintf(os.Stderr, "Deleted %s.\n", *sqlitePath)
		}
	} else if !*noDeleteSQLite {
		fmt.Fprintf(os.Stderr, "\nWARNING: %s still contains decrypted credentials.\n", *sqlitePath)
		ok, err := confirmPrompt(fmt.Sprintf("Delete %s now?", *sqlitePath))
		if err != nil {
			return err
		}
		if ok {
			if err := os.Remove(*sqlitePath); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: could not delete %s: %v\n", *sqlitePath, err)
			} else {
				fmt.Fprintf(os.Stderr, "Deleted %s.\n", *sqlitePath)
			}
		}
	}

	return nil
}

// =============================================================================
// Change detection
// =============================================================================

// computeChanges diffs the original (KeePass) content against the new (SQLite)
// content and returns all detected additions, modifications, and deletions.
func computeChanges(original, updated *DBContent) *Changes {
	changes := &Changes{}

	// Build path lookup maps for display purposes
	origGroupPaths := buildGroupPaths(original.Groups)
	newGroupPaths := buildGroupPaths(updated.Groups)

	// Index original and updated groups by UUID
	origGroups := make(map[string]DBGroup, len(original.Groups))
	for _, g := range original.Groups {
		origGroups[g.UUID] = g
	}
	updatedGroups := make(map[string]DBGroup, len(updated.Groups))
	for _, g := range updated.Groups {
		updatedGroups[g.UUID] = g
	}

	// Index original and updated entries by UUID
	origEntries := make(map[string]DBEntry, len(original.Entries))
	for _, e := range original.Entries {
		origEntries[e.UUID] = e
	}
	updatedEntries := make(map[string]DBEntry, len(updated.Entries))
	for _, e := range updated.Entries {
		updatedEntries[e.UUID] = e
	}

	// Index original entry fields by entry UUID
	origFields := make(map[string]map[string]DBEntryField)
	for _, f := range original.EntryFields {
		if origFields[f.EntryUUID] == nil {
			origFields[f.EntryUUID] = make(map[string]DBEntryField)
		}
		origFields[f.EntryUUID][f.Key] = f
	}
	updatedFields := make(map[string]map[string]DBEntryField)
	for _, f := range updated.EntryFields {
		if updatedFields[f.EntryUUID] == nil {
			updatedFields[f.EntryUUID] = make(map[string]DBEntryField)
		}
		updatedFields[f.EntryUUID][f.Key] = f
	}

	// ── Group changes ──────────────────────────────────────────────────────────

	// Deleted groups
	for uuid, og := range origGroups {
		if _, exists := updatedGroups[uuid]; !exists {
			changes.GroupChanges = append(changes.GroupChanges, GroupChange{
				Kind:    ChangeDeleted,
				UUID:    uuid,
				Name:    og.Name,
				OldPath: origGroupPaths[uuid],
			})
		}
	}

	// Added or modified groups
	for uuid, ng := range updatedGroups {
		og, exists := origGroups[uuid]
		if !exists {
			changes.GroupChanges = append(changes.GroupChanges, GroupChange{
				Kind:    ChangeAdded,
				UUID:    uuid,
				Name:    ng.Name,
				NewPath: newGroupPaths[uuid],
			})
			continue
		}
		diffs := diffGroups(og, ng)
		if og.ParentUUID != ng.ParentUUID {
			changes.GroupChanges = append(changes.GroupChanges, GroupChange{
				Kind:    ChangeMoved,
				UUID:    uuid,
				Name:    ng.Name,
				OldPath: origGroupPaths[uuid],
				NewPath: newGroupPaths[uuid],
			})
		} else if len(diffs) > 0 {
			changes.GroupChanges = append(changes.GroupChanges, GroupChange{
				Kind:       ChangeModified,
				UUID:       uuid,
				Name:       ng.Name,
				OldPath:    origGroupPaths[uuid],
				NewPath:    newGroupPaths[uuid],
				FieldDiffs: diffs,
			})
		}
	}

	// ── Entry changes ──────────────────────────────────────────────────────────

	// Deleted entries
	for uuid, oe := range origEntries {
		if _, exists := updatedEntries[uuid]; !exists {
			title := entryTitle(origFields[uuid])
			changes.EntryChanges = append(changes.EntryChanges, EntryChange{
				Kind:    ChangeDeleted,
				UUID:    uuid,
				Title:   title,
				OldPath: origGroupPaths[oe.GroupUUID],
			})
		}
	}

	// Added or modified entries
	for uuid, ne := range updatedEntries {
		oe, exists := origEntries[uuid]
		title := entryTitle(updatedFields[uuid])
		if !exists {
			changes.EntryChanges = append(changes.EntryChanges, EntryChange{
				Kind:    ChangeAdded,
				UUID:    uuid,
				Title:   title,
				NewPath: newGroupPaths[ne.GroupUUID],
			})
			continue
		}

		fieldDiffs := diffEntryFields(origFields[uuid], updatedFields[uuid])
		metaDiffs := diffEntries(oe, ne)
		allDiffs := append(metaDiffs, fieldDiffs...)

		if oe.GroupUUID != ne.GroupUUID {
			changes.EntryChanges = append(changes.EntryChanges, EntryChange{
				Kind:       ChangeMoved,
				UUID:       uuid,
				Title:      title,
				OldPath:    origGroupPaths[oe.GroupUUID],
				NewPath:    newGroupPaths[ne.GroupUUID],
				FieldDiffs: allDiffs,
			})
		} else if len(allDiffs) > 0 {
			changes.EntryChanges = append(changes.EntryChanges, EntryChange{
				Kind:       ChangeModified,
				UUID:       uuid,
				Title:      title,
				OldPath:    origGroupPaths[oe.GroupUUID],
				NewPath:    newGroupPaths[ne.GroupUUID],
				FieldDiffs: allDiffs,
			})
		}
	}

	// Sort for deterministic output
	sort.Slice(changes.GroupChanges, func(i, j int) bool {
		a, b := changes.GroupChanges[i], changes.GroupChanges[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.UUID < b.UUID
	})
	sort.Slice(changes.EntryChanges, func(i, j int) bool {
		a, b := changes.EntryChanges[i], changes.EntryChanges[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.UUID < b.UUID
	})

	return changes
}

// printChanges writes a human-readable diff to stderr.
func printChanges(changes *Changes, kdbxPath string) {
	fmt.Fprintf(os.Stderr, "\nChanges to be applied to: %s\n", kdbxPath)
	fmt.Fprintln(os.Stderr, strings.Repeat("─", 60))

	if !changes.HasChanges() {
		return
	}

	if len(changes.GroupChanges) > 0 {
		fmt.Fprintf(os.Stderr, "\nGROUPS (%d change(s)):\n", len(changes.GroupChanges))
		for _, gc := range changes.GroupChanges {
			switch gc.Kind {
			case ChangeAdded:
				fmt.Fprintf(os.Stderr, "  + Added:    %q\n", gc.NewPath)
			case ChangeDeleted:
				fmt.Fprintf(os.Stderr, "  - Deleted:  %q\n", gc.OldPath)
			case ChangeMoved:
				fmt.Fprintf(os.Stderr, "  > Moved:    %q  →  %q\n", gc.OldPath, gc.NewPath)
			case ChangeModified:
				fmt.Fprintf(os.Stderr, "  ~ Modified: %q\n", gc.OldPath)
				for _, d := range gc.FieldDiffs {
					if d.Protected {
						fmt.Fprintf(os.Stderr, "      · %s: [protected — changed]\n", d.Field)
					} else {
						fmt.Fprintf(os.Stderr, "      · %s: %q  →  %q\n", d.Field, d.OldValue, d.NewValue)
					}
				}
			}
		}
	}

	if len(changes.EntryChanges) > 0 {
		fmt.Fprintf(os.Stderr, "\nENTRIES (%d change(s)):\n", len(changes.EntryChanges))
		for _, ec := range changes.EntryChanges {
			switch ec.Kind {
			case ChangeAdded:
				fmt.Fprintf(os.Stderr, "  + Added:    %s  /  %q\n", ec.NewPath, ec.Title)
			case ChangeDeleted:
				fmt.Fprintf(os.Stderr, "  - Deleted:  %s  /  %q\n", ec.OldPath, ec.Title)
			case ChangeMoved:
				fmt.Fprintf(os.Stderr, "  > Moved:    %q  from %s  →  %s\n", ec.Title, ec.OldPath, ec.NewPath)
				for _, d := range ec.FieldDiffs {
					printFieldDiff(d)
				}
			case ChangeModified:
				fmt.Fprintf(os.Stderr, "  ~ Modified: %s  /  %q\n", ec.OldPath, ec.Title)
				for _, d := range ec.FieldDiffs {
					printFieldDiff(d)
				}
			}
		}
	}
	fmt.Fprintln(os.Stderr)
}

func printFieldDiff(d FieldDiff) {
	if d.Protected {
		fmt.Fprintf(os.Stderr, "      · %s: [protected — changed]\n", d.Field)
	} else {
		old := truncate(d.OldValue, 60)
		nw := truncate(d.NewValue, 60)
		fmt.Fprintf(os.Stderr, "      · %s: %q  →  %q\n", d.Field, old, nw)
	}
}

// =============================================================================
// Diff helpers
// =============================================================================

// diffGroups returns field-level diffs between two DBGroup values.
func diffGroups(old, new DBGroup) []FieldDiff {
	var diffs []FieldDiff
	check := func(field, o, n string) {
		if o != n {
			diffs = append(diffs, FieldDiff{Field: field, OldValue: o, NewValue: n})
		}
	}
	check("name", old.Name, new.Name)
	check("notes", old.Notes, new.Notes)
	if old.IconID != new.IconID {
		diffs = append(diffs, FieldDiff{Field: "icon_id", OldValue: fmt.Sprintf("%d", old.IconID), NewValue: fmt.Sprintf("%d", new.IconID)})
	}
	check("custom_icon_uuid", old.CustomIconUUID, new.CustomIconUUID)
	check("default_autotype_sequence", old.DefaultAutoTypeSequence, new.DefaultAutoTypeSequence)
	return diffs
}

// diffEntries returns field-level diffs between two DBEntry values (metadata only, not fields).
func diffEntries(old, new DBEntry) []FieldDiff {
	var diffs []FieldDiff
	if old.IconID != new.IconID {
		diffs = append(diffs, FieldDiff{Field: "icon_id", OldValue: fmt.Sprintf("%d", old.IconID), NewValue: fmt.Sprintf("%d", new.IconID)})
	}
	checkStr := func(field, o, n string) {
		if o != n {
			diffs = append(diffs, FieldDiff{Field: field, OldValue: o, NewValue: n})
		}
	}
	checkStr("tags", old.Tags, new.Tags)
	checkStr("foreground_color", old.ForegroundColor, new.ForegroundColor)
	checkStr("background_color", old.BackgroundColor, new.BackgroundColor)
	checkStr("override_url", old.OverrideURL, new.OverrideURL)
	checkStr("times_expiry", old.TimesExpiry, new.TimesExpiry)
	if old.TimesExpires != new.TimesExpires {
		diffs = append(diffs, FieldDiff{Field: "times_expires", OldValue: boolToStr(old.TimesExpires), NewValue: boolToStr(new.TimesExpires)})
	}
	return diffs
}

// diffEntryFields returns field-level diffs between two maps of entry fields.
func diffEntryFields(old, new map[string]DBEntryField) []FieldDiff {
	if old == nil {
		old = make(map[string]DBEntryField)
	}
	if new == nil {
		new = make(map[string]DBEntryField)
	}

	var diffs []FieldDiff
	allKeys := make(map[string]struct{})
	for k := range old {
		allKeys[k] = struct{}{}
	}
	for k := range new {
		allKeys[k] = struct{}{}
	}

	// Sort keys for deterministic output
	keys := make([]string, 0, len(allKeys))
	for k := range allKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, key := range keys {
		ov, inOld := old[key]
		nv, inNew := new[key]
		switch {
		case inOld && !inNew:
			diffs = append(diffs, FieldDiff{
				Field:     key + " (removed)",
				OldValue:  ov.Value,
				Protected: ov.IsProtected,
			})
		case !inOld && inNew:
			diffs = append(diffs, FieldDiff{
				Field:     key + " (added)",
				NewValue:  nv.Value,
				Protected: nv.IsProtected,
			})
		case inOld && inNew:
			if ov.Value != nv.Value || ov.IsProtected != nv.IsProtected {
				diffs = append(diffs, FieldDiff{
					Field:     key,
					OldValue:  ov.Value,
					NewValue:  nv.Value,
					Protected: nv.IsProtected || ov.IsProtected,
				})
			}
		}
	}
	return diffs
}

// =============================================================================
// Path and display helpers
// =============================================================================

// buildGroupPaths returns a map of group UUID → slash-separated path string
// (e.g. "Root/Personal/Banking"). The root group has path equal to its name.
func buildGroupPaths(groups []DBGroup) map[string]string {
	byUUID := make(map[string]DBGroup, len(groups))
	for _, g := range groups {
		byUUID[g.UUID] = g
	}

	paths := make(map[string]string, len(groups))
	var resolve func(uuid string) string
	resolve = func(uuid string) string {
		if p, ok := paths[uuid]; ok {
			return p
		}
		g, ok := byUUID[uuid]
		if !ok {
			return uuid
		}
		if g.ParentUUID == "" {
			paths[uuid] = g.Name
		} else {
			paths[uuid] = resolve(g.ParentUUID) + "/" + g.Name
		}
		return paths[uuid]
	}
	for _, g := range groups {
		resolve(g.UUID)
	}
	return paths
}

// entryTitle returns the Title field value from a field map, or "(no title)".
func entryTitle(fields map[string]DBEntryField) string {
	if f, ok := fields["Title"]; ok && f.Value != "" {
		return f.Value
	}
	return "(no title)"
}

// truncate shortens a string to maxLen characters, appending "…" if cut.
func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "…"
}
