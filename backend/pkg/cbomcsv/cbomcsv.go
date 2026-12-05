// Package cbomcsv turns a CycloneDX CBOM document into CSV (feature 0110
// §5.13, D7): one row per crypto-asset occurrence, the advisory's "simple
// list of products, owners, and where the algorithms are operationally used".
// The backend's `?format=csv` download and the CI client both call Write, so
// the columns and the formula guard have one definition.
package cbomcsv

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Header is the CSV header row, in column order.
var Header = []string{
	"algorithm", "primitive", "class", "quantum", "key_size",
	"file", "line", "library", "library_version", "owner",
}

const ownersPrefix = "owners="

// ErrNotCycloneDX is returned for a JSON document that is not CycloneDX.
var ErrNotCycloneDX = errors.New("cbomcsv: not a CycloneDX document")

type document struct {
	BOMFormat    string       `json:"bomFormat"`
	Components   []component  `json:"components"`
	Dependencies []dependency `json:"dependencies"`
}

type component struct {
	Type             string     `json:"type"`
	BOMRef           string     `json:"bom-ref"`
	Name             string     `json:"name"`
	Version          string     `json:"version"`
	CryptoProperties cryptoProp `json:"cryptoProperties"`
	Evidence         struct {
		Occurrences []occurrence `json:"occurrences"`
	} `json:"evidence"`
	Properties []property `json:"properties"`
}

type cryptoProp struct {
	AlgorithmProperties struct {
		Primitive              string `json:"primitive"`
		ParameterSetIdentifier string `json:"parameterSetIdentifier"`
	} `json:"algorithmProperties"`
}

type occurrence struct {
	Location          string `json:"location"`
	Line              *int   `json:"line"`
	AdditionalContext string `json:"additionalContext"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type dependency struct {
	Ref      string   `json:"ref"`
	Provides []string `json:"provides"`
}

// libraryRef is the name and version of the library that provides an asset.
type libraryRef struct{ name, version string }

// Write renders the CycloneDX JSON doc as CSV on w.
func Write(w io.Writer, doc []byte) error {
	var d document
	if err := json.Unmarshal(doc, &d); err != nil {
		return fmt.Errorf("cbomcsv: decode document: %w", err)
	}
	if d.BOMFormat != "CycloneDX" {
		return ErrNotCycloneDX
	}
	cw := csv.NewWriter(w)
	_ = cw.Write(Header)
	providers := providersByAsset(d)
	for i := range d.Components {
		writeAsset(cw, &d.Components[i], providers[d.Components[i].BOMRef])
	}
	cw.Flush()
	return cw.Error()
}

// providersByAsset maps an asset bom-ref to the libraries whose dependency
// entry lists it in `provides`, in document order.
func providersByAsset(d document) map[string][]libraryRef {
	libs := librariesByRef(d.Components)
	out := make(map[string][]libraryRef)
	for _, dep := range d.Dependencies {
		if lib, ok := libs[dep.Ref]; ok {
			addProvider(out, lib, dep.Provides)
		}
	}
	return out
}

// librariesByRef maps a library component's bom-ref to its name and version.
func librariesByRef(cs []component) map[string]libraryRef {
	libs := make(map[string]libraryRef, len(cs))
	for _, c := range cs {
		if c.Type == "library" {
			libs[c.BOMRef] = libraryRef{c.Name, c.Version}
		}
	}
	return libs
}

func addProvider(out map[string][]libraryRef, lib libraryRef, refs []string) {
	for _, ref := range refs {
		out[ref] = append(out[ref], lib)
	}
}

// writeAsset writes one row per occurrence of a crypto asset; any other
// component type gives no row.
func writeAsset(cw *csv.Writer, c *component, libs []libraryRef) {
	if c.Type != "cryptographic-asset" {
		return
	}
	props := propertyMap(c.Properties)
	libName, libVersion := joinLibraries(libs)
	alg := c.CryptoProperties.AlgorithmProperties
	for _, o := range c.Evidence.Occurrences {
		_ = cw.Write(guardAll([]string{
			c.Name, alg.Primitive, props["vulture:pqc_class"], props["vulture:quantum"],
			alg.ParameterSetIdentifier, o.Location, lineCell(o.Line), libName, libVersion,
			owners(o.AdditionalContext),
		}))
	}
}

func propertyMap(ps []property) map[string]string {
	m := make(map[string]string, len(ps))
	for _, p := range ps {
		m[p.Name] = p.Value
	}
	return m
}

func joinLibraries(libs []libraryRef) (string, string) {
	names := make([]string, len(libs))
	versions := make([]string, len(libs))
	for i, l := range libs {
		names[i], versions[i] = l.name, l.version
	}
	return strings.Join(names, "; "), strings.Join(versions, "; ")
}

func lineCell(line *int) string {
	if line == nil {
		return ""
	}
	return strconv.Itoa(*line)
}

// owners returns the owner list of an occurrence's "owners=@a @b" context.
func owners(context string) string {
	rest, ok := strings.CutPrefix(strings.TrimSpace(context), ownersPrefix)
	if !ok {
		return ""
	}
	return strings.TrimSpace(rest)
}

func guardAll(cells []string) []string {
	for i, c := range cells {
		cells[i] = Guard(c)
	}
	return cells
}

// Guard prefixes a cell a spreadsheet would read as a formula (it starts
// with =, +, -, @, TAB or CR) with a single quote.
func Guard(cell string) string {
	if cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
		return "'" + cell
	}
	return cell
}
