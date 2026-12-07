// SPDX-License-Identifier: MIT

// Command lantern-static builds a static Lantern library (SPEC.md § 21) from a folder of files and a
// metadata file (see static.Metadata):
//
//	lantern-static DIR --out OUT [--metadata FILE] [--page-size 100] [--language en] [--name …] [--uid …]
//
// It writes OUT/lantern.json and OUT/v1/, and nothing else of OUT. The library's uid never changes: it is
// --uid, the metadata's, the earlier export's, or a new one. `python3 spec/conformance/run.py --static OUT`
// checks what it wrote.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/static"
)

func main() { os.Exit(run(os.Args[1:], os.Stderr)) }

func run(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("lantern-static", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "where the library is written (required)")
	metadata := fs.String("metadata", "", "the metadata file (default: <folder>/"+static.MetadataFile+")")
	pageSize := fs.Int("page-size", static.DefaultPageSize, "items per page, 1 to 1000")
	language := fs.String("language", "", "the language of its texts (default: the metadata's, else en)")
	name := fs.String("name", "", "the library's name (default: the metadata's)")
	uid := fs.String("uid", "", "its uid, which never changes (default: the metadata's, the earlier export's, or a new one)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: lantern-static [flags] FOLDER --out OUT\n\nBuilds a static Lantern library (SPEC.md § 21) from a folder of files.")
		fs.PrintDefaults()
	}
	// flags may follow the folder, as the other languages' generators take them
	var folder string
	rest := args
	for len(rest) > 0 {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		if folder != "" {
			fmt.Fprintln(stderr, "lantern-static: one folder only")
			return 2
		}
		folder, rest = fs.Arg(0), fs.Args()[1:]
	}
	if folder == "" || *out == "" {
		fs.Usage()
		return 2
	}
	if err := build(folder, *out, *metadata, *pageSize, *language, *name, *uid, stderr); err != nil {
		fmt.Fprintf(stderr, "lantern-static: %v\n", err)
		return 2
	}
	return 0
}

func build(folder, out, metadata string, pageSize int, language, name, uid string, stderr io.Writer) error {
	if metadata == "" {
		metadata = filepath.Join(folder, static.MetadataFile)
	}
	meta, err := static.ReadMetadata(metadata)
	if err != nil {
		return err
	}
	src, err := static.FromFolder(folder, meta)
	if err != nil {
		return err
	}
	first := func(values ...string) string {
		for _, v := range values {
			if v != "" {
				return v
			}
		}
		return ""
	}
	uid = first(uid, meta.UID, earlierUID(out), lantern.NewUID())
	sum, err := static.Export(out, src, static.ExportOptions{
		UID: uid, Name: first(name, meta.Name, "Lantern library"), PageSize: pageSize, Language: first(language, meta.Language, "en"),
	})
	if err != nil {
		return err
	}
	platforms := "no platform"
	if len(sum.Platforms) > 0 {
		platforms = fmt.Sprint(sum.Platforms)
	}
	fmt.Fprintf(stderr, "lantern-static: %d document(s) and %d file(s) written to %s (%s)\n", sum.Documents, sum.Files, out, platforms)
	return nil
}

// earlierUID is the uid of the lantern.json an earlier export left in out.
func earlierUID(out string) string {
	raw, err := os.ReadFile(filepath.Join(out, static.HandshakeFile))
	if err != nil {
		return ""
	}
	var doc struct {
		UID string `json:"uid"`
	}
	if json.Unmarshal(raw, &doc) != nil || !lantern.IsValidUID(doc.UID) {
		return ""
	}
	return doc.UID
}
