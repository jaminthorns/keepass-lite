package main

import (
	_ "embed"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

//go:embed schema.sql
var schemaSQL string

func runExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	sqlitePath := fs.String("sqlite-path", "", "path to output SQLite file (default: <kdbx_name>.sqlite in current directory)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: keepass-lite export [--sqlite-path=PATH] <KDBX_FILE>")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return fmt.Errorf("expected exactly one positional argument: path to .kdbx file")
	}

	kdbxPath := fs.Arg(0)

	// Determine output path
	outPath := *sqlitePath
	if outPath == "" {
		base := filepath.Base(kdbxPath)
		ext := filepath.Ext(base)
		name := strings.TrimSuffix(base, ext)
		outPath = filepath.Join(".", name+".sqlite")
	}

	// Confirm overwrite if the file already exists
	if _, err := os.Stat(outPath); err == nil {
		ok, err := confirmPrompt(fmt.Sprintf("File %q already exists. Overwrite?", outPath))
		if err != nil {
			return err
		}
		if !ok {
			fmt.Fprintln(os.Stderr, "Aborted.")
			return nil
		}
	}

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

	// Convert to flat representation
	fmt.Fprintln(os.Stderr, "Converting...")
	content := kpToDBContent(kpDB)

	// Create SQLite database and write content
	fmt.Fprintf(os.Stderr, "Writing %s...\n", outPath)
	sqlDB, err := createSQLiteDB(outPath, schemaSQL)
	if err != nil {
		return fmt.Errorf("creating SQLite database: %w", err)
	}
	defer sqlDB.Close()

	if err := writeDBContent(sqlDB, content); err != nil {
		return fmt.Errorf("writing content: %w", err)
	}

	// Summary
	groupCount := len(content.Groups)
	entryCount := len(content.Entries)
	fmt.Fprintf(os.Stderr, "Export complete: %s\n", outPath)
	fmt.Fprintf(os.Stderr, "  %d group(s), %d entr(ies)\n", groupCount, entryCount)
	fmt.Fprintf(os.Stderr, "\nWARNING: %s contains decrypted credentials.\n", outPath)
	fmt.Fprintf(os.Stderr, "         Delete it when you are done editing.\n")

	return nil
}
