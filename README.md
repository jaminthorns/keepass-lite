# keepass-lite

I wanted a tool to make bulk changes to a KeePass database. I figured a tool
that could export a KeePass database to a SQLite database and then import the
changes (showing the diff before confirmation) would be a nice interface. I
vibe-coded this in a short session with Claude Code with little instruction
other than the [initial prompt](docs/initial_prompt.md). Everything below this
sign is AI-generated, use at your own peril.


```
 ___________
/           \
|  🤖🤖🤖  |
\___________/
     | |
     | |
   _\| |/^
```

Convert KeePassXC (`.kdbx`) databases to and from SQLite for bulk editing with
standard SQL tools. Export your database to SQLite, make changes, then import
back into KeePassXC.

> **Warning:** The SQLite file contains decrypted credentials. Delete it when
> you're done.

## Install

```sh
go install .
```

## Usage

```
keepass-lite export [--sqlite-path=PATH] <KDBX_FILE>
keepass-lite import [--dry-run] [--delete-sqlite|--no-delete-sqlite] --sqlite-path=PATH <KDBX_FILE>
```

### export

Decrypts a `.kdbx` file and writes its contents to an SQLite database.

```sh
keepass-lite export ~/passwords.kdbx
# Output: ./passwords.sqlite (default)

keepass-lite export --sqlite-path=/tmp/pw.sqlite ~/passwords.kdbx
```

### import

Reads the SQLite file, diffs it against the live `.kdbx`, shows a summary of
changes, and applies them after confirmation.

```sh
# Preview changes without writing
keepass-lite import --dry-run --sqlite-path=/tmp/pw.sqlite ~/passwords.kdbx

# Apply changes, delete SQLite file automatically afterwards
keepass-lite import --delete-sqlite --sqlite-path=/tmp/pw.sqlite ~/passwords.kdbx
```

## SQLite Schema

| Table | Description |
|---|---|
| `metadata` | Database-level settings (name, description, recycle bin, etc.) |
| `groups` | Folder hierarchy; `parent_uuid = ''` marks the root group |
| `entries` | One row per entry; references `groups.uuid` |
| `entry_fields` | All string fields: `Title`, `UserName`, `Password`, `URL`, `Notes`, custom fields |
| `attachments` | Binary files attached to entries |
| `autotype_associations` | Window/sequence pairs for auto-type |
| `entry_history` | Read-only snapshots managed by KeePassXC |

Standard `entry_fields` keys: `Title`, `UserName`, `Password`, `URL`, `Notes`.
TOTP fields: `otp` (URI format), `TOTP Seed`, `TOTP Settings`. Extra URLs:
`KP2A_URL_1` … `KP2A_URL_9`.

## Bulk editing examples

Open the exported SQLite file:

```sh
sqlite3 passwords.sqlite
```

**Append a tag to all entries in a group:**

```sql
UPDATE entries
SET tags = CASE WHEN tags = '' THEN 'archived' ELSE tags || ';archived' END
WHERE group_uuid = (
    SELECT uuid FROM groups WHERE name = 'Old Work'
);
```

**Replace a domain across all URL fields:**

```sql
UPDATE entry_fields
SET value = replace(value, 'oldcompany.com', 'newcompany.com')
WHERE key = 'URL' AND value LIKE '%oldcompany.com%';
```

**Move all entries from one group into another:**

```sql
UPDATE entries
SET group_uuid = (SELECT uuid FROM groups WHERE name = 'Personal')
WHERE group_uuid = (SELECT uuid FROM groups WHERE name = 'Inbox');
```

**Expire all entries that haven't been accessed in over a year:**

```sql
UPDATE entries
SET times_expires = 1,
    times_expiry  = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
WHERE times_accessed < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-1 year');
```

After editing, import the changes back:

```sh
keepass-lite import --sqlite-path=passwords.sqlite ~/passwords.kdbx
```
