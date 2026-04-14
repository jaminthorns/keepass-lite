package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"syscall"

	"golang.org/x/term"
)

// stdinReader is a shared buffered reader over stdin so that promptPassword
// and confirmPrompt don't over-consume the input buffer when stdin is piped.
var stdinReader = bufio.NewReader(os.Stdin)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	var err error
	switch os.Args[1] {
	case "export":
		err = runExport(os.Args[2:])
	case "import":
		err = runImport(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "error: unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprint(os.Stderr, `keepass-lite — Convert KeePassXC databases to/from SQLite for easy editing

Usage:
  keepass-lite export [--sqlite-path=PATH] <KDBX_FILE>
  keepass-lite import [--dry-run] [--delete-sqlite|--no-delete-sqlite] --sqlite-path=PATH <KDBX_FILE>

Commands:
  export   Export a KeePassXC (.kdbx) database to an SQLite file.
           Edit the SQLite file freely, then use import to apply changes.
           Default output path: same directory and filename as the .kdbx file,
           with a .sqlite extension.

  import   Read changes from an SQLite file and apply them to a KeePassXC database.
           Use --dry-run to preview changes without modifying the .kdbx file.
           After a successful import, you will be asked whether to delete the SQLite
           file (it contains decrypted credentials). Override with --delete-sqlite or
           --no-delete-sqlite.

Examples:
  keepass-lite export ~/passwords.kdbx
  keepass-lite export --sqlite-path=/tmp/pw.sqlite ~/passwords.kdbx
  keepass-lite import --sqlite-path=/tmp/pw.sqlite ~/passwords.kdbx
  keepass-lite import --dry-run --sqlite-path=/tmp/pw.sqlite ~/passwords.kdbx
`)
}

// promptPassword reads a password from the terminal without echoing input.
// If stdin is not a TTY (e.g. piped input), reads a plain line from stdin instead.
func promptPassword(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	if term.IsTerminal(int(syscall.Stdin)) {
		pwd, err := term.ReadPassword(int(syscall.Stdin))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return string(pwd), nil
	}
	// Non-TTY fallback: read a line from stdin (used in scripts/tests).
	// Uses the shared stdinReader to avoid over-consuming the input buffer.
	line, err := stdinReader.ReadString('\n')
	fmt.Fprintln(os.Stderr)
	if err != nil && line == "" {
		return "", fmt.Errorf("no password provided on stdin")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// confirmPrompt asks a yes/no question and returns true if the user answers yes.
func confirmPrompt(prompt string) (bool, error) {
	fmt.Fprintf(os.Stderr, "%s [y/N]: ", prompt)
	line, err := stdinReader.ReadString('\n')
	if err != nil && line == "" {
		fmt.Fprintln(os.Stderr)
		return false, nil
	}
	response := strings.TrimRight(line, "\r\n")
	return response == "y" || response == "Y" || response == "yes" || response == "Yes", nil
}
