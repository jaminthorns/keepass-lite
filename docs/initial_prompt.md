Create a Go CLI that operates under 2 modes:

## Modes

### Export Mode

```
keepass-lite export [--sqlite-path=<PATH_TO_SQLITE_FILE>] <PATH_TO_KEEPASS_DB_FILE>
```

- Take as a required argument the path of a KeePassXC database file to read from
- Take as an optional argument the path of the SQLite file to be generated
  - Write to file with same filename but different extension (`.kdbx` -> `.sqlite`) in current folder if not provided
- Ask for user confirmation if overwriting the SQLite file
- Convert the KeePassXC database into an SQLite database

### Import Mode

```
keepass-lite import [--dry-run] [--delete-sqlite|--no-delete-sqlite] --sqlite-path=<PATH_TO_SQLITE_FILE> <PATH_TO_KEEPASS_DB_FILE>
```

- Take as a required argument the path of a KeePassXC database file to be changed
- Take as a required argument the path of the SQLite file to be generated
- When run with `--dry-run`, only print changes to be made to KeePassXC database
- When run without `--dry-run`
  - Print changes to be made to KeePassXC database
  - Ask for user confirmation before making changes to KeePassXC database
  - Make changes if confirmed
  - Ask user if they'd like to delete SQLite file (as it contains the sensitive contents of the KeePassXC database) unless user has provided `--delete-sqlite` or `--no-delete-sqlite` flags

## General Requirements

When run in either mode, decryption of the KeePassXC database will be needed. Prompt the user for their password to decrypt. Use an existing library for accessing the contents of the KeePassXC database if it exists.

The SQLite database structure will be the main interface for making changes to the KeePassXC database. It should be well documentation and cover all functionality of KeePassXC. If there exists a library for accessing KeePass databases that don't offer access to specific KeePassXC functionality, ask me how to proceed.

Use a standard library for command line argument parsing.
