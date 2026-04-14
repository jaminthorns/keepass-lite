-- =============================================================================
-- keepass-lite SQLite Schema
-- =============================================================================
-- This database mirrors the structure of a KeePassXC (.kdbx) file.
-- Use `keepass-lite export` to populate it, edit the tables freely, then
-- use `keepass-lite import` to sync your changes back into KeePassXC.
--
-- IMPORTANT NOTES:
--   - UUIDs use standard 8-4-4-4-12 hex format (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)
--     To generate a new UUID in SQLite:
--       SELECT lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' ||
--              substr(lower(hex(randomblob(2))),2) || '-' ||
--              substr('89ab', abs(random()) % 4 + 1, 1) ||
--              substr(lower(hex(randomblob(2))),2) || '-' || lower(hex(randomblob(6)));
--   - Timestamps are ISO 8601 strings: "2006-01-02T15:04:05Z" (always UTC)
--   - Booleans are INTEGER: 0 = false, 1 = true
--   - NULL integer booleans on group settings mean "inherit from parent"
--   - The `entry_history` and `entry_history_fields` tables are READ-ONLY;
--     changes to them are ignored on import. KeePassXC manages history automatically.
-- =============================================================================

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

-- =============================================================================
-- Database-level metadata
-- =============================================================================
-- Reflects the KeePassXC database header / Meta section.
-- All values are strings. Do not add or remove keys—only edit values.
-- =============================================================================
CREATE TABLE IF NOT EXISTS metadata (
    key   TEXT NOT NULL PRIMARY KEY,
    value TEXT
);
-- Keys populated on export:
--   generator               - creating application (e.g. "KeePassXC")
--   database_name           - display name shown in KeePassXC title bar
--   database_description    - optional description text
--   default_username        - pre-filled username for new entries
--   maintenance_history_days- days of history to retain per entry
--   color                   - database accent color as hex (e.g. "#4C97FF")
--   recycle_bin_enabled     - "1" or "0"
--   recycle_bin_uuid        - UUID of the Recycle Bin group (do not delete this group)
--   history_max_items       - max history snapshots stored per entry
--   history_max_size        - max total byte size of all history data

-- =============================================================================
-- Database-level custom data
-- =============================================================================
-- KeePassXC stores its own internal bookkeeping here (e.g. browser-integration
-- settings, KPXC schema versions). Edit with care; unknown keys are preserved.
-- =============================================================================
CREATE TABLE IF NOT EXISTS database_custom_data (
    key                    TEXT NOT NULL PRIMARY KEY,
    value                  TEXT,
    last_modification_time TEXT  -- ISO 8601, nullable
);

-- =============================================================================
-- Custom icons
-- =============================================================================
-- User-uploaded icons that can be assigned to groups or entries.
-- `data` is the raw PNG/image bytes. `uuid` links to groups.custom_icon_uuid
-- and entries.custom_icon_uuid.
-- =============================================================================
CREATE TABLE IF NOT EXISTS custom_icons (
    uuid                   TEXT NOT NULL PRIMARY KEY, -- 8-4-4-4-12 hex
    data                   BLOB NOT NULL,             -- raw image bytes (PNG)
    name                   TEXT,                      -- display name (KeePassXC 2.7+)
    last_modification_time TEXT                       -- ISO 8601, nullable
);

-- =============================================================================
-- Groups (folders)
-- =============================================================================
-- The root group has parent_uuid = '' (empty string).
-- Nested groups reference their parent via parent_uuid.
-- sort_order controls sibling ordering (0-based ascending).
-- =============================================================================
CREATE TABLE IF NOT EXISTS groups (
    uuid                       TEXT    NOT NULL PRIMARY KEY, -- 8-4-4-4-12 hex
    parent_uuid                TEXT    NOT NULL DEFAULT '',  -- '' = root group
    name                       TEXT    NOT NULL,
    notes                      TEXT    NOT NULL DEFAULT '',
    icon_id                    INTEGER NOT NULL DEFAULT 48,  -- 0-68 standard KeePass icons; 48 = folder
    custom_icon_uuid           TEXT             DEFAULT '',  -- overrides icon_id if non-empty
    is_expanded                INTEGER NOT NULL DEFAULT 1,   -- 1 = group shown expanded in UI
    default_autotype_sequence  TEXT    NOT NULL DEFAULT '',  -- empty = use database default
    enable_autotype            INTEGER          DEFAULT NULL,-- NULL=inherit, 1=on, 0=off
    enable_searching           INTEGER          DEFAULT NULL,-- NULL=inherit, 1=on, 0=off
    last_top_visible_entry     TEXT    NOT NULL DEFAULT '',  -- UUID of last visible entry in UI
    times_created              TEXT,                        -- ISO 8601
    times_modified             TEXT,                        -- ISO 8601
    times_accessed             TEXT,                        -- ISO 8601
    times_location_changed     TEXT,                        -- ISO 8601
    times_expiry               TEXT,                        -- ISO 8601; only relevant if times_expires=1
    times_expires              INTEGER NOT NULL DEFAULT 0,
    times_usage_count          INTEGER NOT NULL DEFAULT 0,
    sort_order                 INTEGER NOT NULL DEFAULT 0    -- position among siblings
);

-- =============================================================================
-- Group custom data
-- =============================================================================
CREATE TABLE IF NOT EXISTS group_custom_data (
    group_uuid             TEXT NOT NULL REFERENCES groups(uuid) ON DELETE CASCADE,
    key                   TEXT NOT NULL,
    value                 TEXT,
    last_modification_time TEXT,  -- ISO 8601, nullable
    PRIMARY KEY (group_uuid, key)
);

-- =============================================================================
-- Entries
-- =============================================================================
-- Each entry belongs to exactly one group (group_uuid).
-- Standard credential fields (Title, UserName, Password, URL, Notes) are stored
-- in `entry_fields`. Any additional fields are also in `entry_fields`.
-- sort_order controls ordering within the group.
-- =============================================================================
CREATE TABLE IF NOT EXISTS entries (
    uuid                       TEXT    NOT NULL PRIMARY KEY, -- 8-4-4-4-12 hex
    group_uuid                 TEXT    NOT NULL REFERENCES groups(uuid) ON DELETE CASCADE,
    icon_id                    INTEGER NOT NULL DEFAULT 0,   -- 0 = key icon (default entry icon)
    custom_icon_uuid           TEXT             DEFAULT '',  -- overrides icon_id if non-empty
    foreground_color           TEXT    NOT NULL DEFAULT '',  -- "#RRGGBB" or empty for default
    background_color           TEXT    NOT NULL DEFAULT '',  -- "#RRGGBB" or empty for default
    override_url               TEXT    NOT NULL DEFAULT '',  -- overrides URL field for browser matching
    tags                       TEXT    NOT NULL DEFAULT '',  -- semicolon-separated list, e.g. "work;finance"
    times_created              TEXT,                        -- ISO 8601
    times_modified             TEXT,                        -- ISO 8601
    times_accessed             TEXT,                        -- ISO 8601
    times_location_changed     TEXT,                        -- ISO 8601
    times_expiry               TEXT,                        -- ISO 8601; only relevant if times_expires=1
    times_expires              INTEGER NOT NULL DEFAULT 0,
    times_usage_count          INTEGER NOT NULL DEFAULT 0,
    autotype_enabled           INTEGER NOT NULL DEFAULT 1,
    autotype_obfuscation       INTEGER NOT NULL DEFAULT 0,  -- 0=none, 1=use two-channel obfuscation
    autotype_default_sequence  TEXT    NOT NULL DEFAULT '',  -- empty = use database/group default
    sort_order                 INTEGER NOT NULL DEFAULT 0   -- position within group
);

-- =============================================================================
-- Entry fields
-- =============================================================================
-- Stores all string fields for an entry, both standard and custom.
--
-- Standard field keys (case-sensitive, defined by KeePass spec):
--   Title     - entry title
--   UserName  - username / login name
--   Password  - password (is_protected should be 1)
--   URL       - primary URL
--   Notes     - free-form notes (may be multi-line)
--
-- KeePassXC TOTP fields:
--   otp               - full TOTP URI: "otpauth://totp/Issuer:user?secret=...&issuer=..."
--   TOTP Seed         - raw TOTP secret, legacy format (prefer `otp` URI above)
--   TOTP Settings     - legacy TOTP params: "<period>;<digits>" e.g. "30;6"
--
-- Additional URL fields (browser-extension convention):
--   KP2A_URL_1 ... KP2A_URL_9  - extra URLs matched by the browser extension
--
-- Any other key is treated as a custom string field.
-- =============================================================================
CREATE TABLE IF NOT EXISTS entry_fields (
    entry_uuid   TEXT    NOT NULL REFERENCES entries(uuid) ON DELETE CASCADE,
    key          TEXT    NOT NULL,
    value        TEXT    NOT NULL DEFAULT '',
    is_protected INTEGER NOT NULL DEFAULT 0,  -- 1 = mark as memory-protected in KeePassXC
    PRIMARY KEY (entry_uuid, key)
);

-- =============================================================================
-- Entry custom data
-- =============================================================================
-- KeePassXC stores per-entry internal data here. Common keys (do not edit):
--   KPXC_DECRYPTED_HISTORY_ENTRIES  - internal cache
--   KeePassXC_Preview_*             - entry preview UI state
-- You may add your own keys; they will round-trip safely.
-- =============================================================================
CREATE TABLE IF NOT EXISTS entry_custom_data (
    entry_uuid             TEXT NOT NULL REFERENCES entries(uuid) ON DELETE CASCADE,
    key                   TEXT NOT NULL,
    value                 TEXT,
    last_modification_time TEXT,  -- ISO 8601, nullable
    PRIMARY KEY (entry_uuid, key)
);

-- =============================================================================
-- Auto-type associations
-- =============================================================================
-- Each row maps a window title pattern to a key sequence for auto-type.
-- `window` is a glob pattern matched against the active window title.
-- `sequence` is a KeePass auto-type sequence (e.g. "{USERNAME}{TAB}{PASSWORD}{ENTER}").
-- An empty sequence means "use the entry/database default sequence".
-- Delete all rows for an entry to rely solely on the default sequence.
-- =============================================================================
CREATE TABLE IF NOT EXISTS autotype_associations (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_uuid  TEXT    NOT NULL REFERENCES entries(uuid) ON DELETE CASCADE,
    window      TEXT    NOT NULL,  -- window title glob, e.g. "GitHub - *"
    sequence    TEXT    NOT NULL   -- key sequence, empty = use default
);

-- =============================================================================
-- Attachments
-- =============================================================================
-- Binary files attached to entries. `data` stores the raw file bytes.
-- Multiple attachments per entry are supported.
-- =============================================================================
CREATE TABLE IF NOT EXISTS attachments (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_uuid  TEXT    NOT NULL REFERENCES entries(uuid) ON DELETE CASCADE,
    filename    TEXT    NOT NULL,  -- displayed filename in KeePassXC
    data        BLOB    NOT NULL   -- raw file bytes
);

-- =============================================================================
-- Entry history  [READ-ONLY — changes here are ignored on import]
-- =============================================================================
-- Previous versions of entries, oldest first (history_index = 0 is oldest).
-- KeePassXC automatically adds to history when an entry is saved; you do not
-- need to manage this table manually.
-- history_index values are contiguous starting at 0 for each entry.
-- =============================================================================
CREATE TABLE IF NOT EXISTS entry_history (
    id                         INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_uuid                 TEXT    NOT NULL REFERENCES entries(uuid) ON DELETE CASCADE,
    history_index              INTEGER NOT NULL,  -- 0 = oldest snapshot
    icon_id                    INTEGER NOT NULL DEFAULT 0,
    custom_icon_uuid           TEXT             DEFAULT '',
    foreground_color           TEXT    NOT NULL DEFAULT '',
    background_color           TEXT    NOT NULL DEFAULT '',
    override_url               TEXT    NOT NULL DEFAULT '',
    tags                       TEXT    NOT NULL DEFAULT '',
    times_created              TEXT,
    times_modified             TEXT,
    times_accessed             TEXT,
    times_location_changed     TEXT,
    times_expiry               TEXT,
    times_expires              INTEGER NOT NULL DEFAULT 0,
    times_usage_count          INTEGER NOT NULL DEFAULT 0,
    autotype_enabled           INTEGER NOT NULL DEFAULT 1,
    autotype_obfuscation       INTEGER NOT NULL DEFAULT 0,
    autotype_default_sequence  TEXT    NOT NULL DEFAULT '',
    UNIQUE (entry_uuid, history_index)
);

-- =============================================================================
-- Entry history fields  [READ-ONLY — changes here are ignored on import]
-- =============================================================================
CREATE TABLE IF NOT EXISTS entry_history_fields (
    history_id   INTEGER NOT NULL REFERENCES entry_history(id) ON DELETE CASCADE,
    key          TEXT    NOT NULL,
    value        TEXT    NOT NULL DEFAULT '',
    is_protected INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (history_id, key)
);

-- =============================================================================
-- Deleted objects
-- =============================================================================
-- KeePass tracks permanently deleted UUIDs so that sync/merge knows not to
-- re-create deleted items. This table is informational; entries here are
-- applied to the KeePassXC database on import.
-- =============================================================================
CREATE TABLE IF NOT EXISTS deleted_objects (
    uuid          TEXT NOT NULL PRIMARY KEY,  -- UUID of deleted item
    deletion_time TEXT                        -- ISO 8601 when it was permanently deleted
);
