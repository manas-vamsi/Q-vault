// Command train builds internal/intake/model.json, the document-type model
// qvault scan uses. It generates varied example documents from templates.go,
// scores a model on the held-out last template of each type (wording it
// never saw), then trains the shipped model on every template.
//
//	go run ./internal/intake/train
package main

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/manas-vamsi/Q-vault/internal/intake"
)

const (
	perTemplate = 120 // generated documents per template
	minCount    = 2   // features seen fewer times are dropped
)

func main() {
	rng := rand.New(rand.NewPCG(1, 2026))
	labels := make([]string, 0, len(templates))
	for l := range templates {
		labels = append(labels, l)
	}
	sort.Strings(labels)

	// 1. Score on held-out wording.
	m := train(labels, rng, true)
	fmt.Println("Held-out accuracy (last template of each type, never trained on):")
	correct, total, lockOK, missed := 0, 0, 0, 0
	for _, l := range labels {
		ts := templates[l]
		ok, unknown := 0, 0
		confused := map[string]int{}
		for range perTemplate {
			got, _ := m.Classify(fill(ts[len(ts)-1], rng))
			// Type-only decision (no personal-data rules): did we lock exactly
			// what should be locked? Unknown counts as locked, as in qvault.
			want, _ := intake.ShouldLock(l, nil)
			if have, _ := intake.ShouldLock(got, nil); have == want {
				lockOK++
			} else if want {
				missed++
			}
			switch got {
			case l:
				ok++
			case intake.Unknown:
				unknown++
			default:
				confused[got]++
			}
		}
		correct += ok
		total += perTemplate
		fmt.Printf("  %-20s %5.1f%%  unknown %d  wrong %v\n", l, 100*float64(ok)/perTemplate, unknown, confused)
	}
	fmt.Printf("Overall: %.1f%% (%d/%d)\n", 100*float64(correct)/float64(total), correct, total)
	fmt.Printf("Lock decision right: %.1f%%; sensitive documents left unlocked: %d of %d (by type alone, before personal-data rules)\n",
		100*float64(lockOK)/float64(total), missed, total)

	// 2. Ship a model trained on everything.
	m = train(labels, rng, false)
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile("internal/intake/model.json", b, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "run from the repository root:", err)
		os.Exit(1)
	}
	fmt.Printf("Wrote internal/intake/model.json: %d labels, %d features, %d KB\n", len(labels), len(m.Counts), len(b)/1024)
}

func train(labels []string, rng *rand.Rand, holdOut bool) *intake.Model {
	m := &intake.Model{Labels: labels, Docs: make([]int, len(labels)), Totals: make([]int, len(labels)), Counts: map[string][]int32{}}
	for i, l := range labels {
		ts := templates[l]
		if holdOut {
			ts = ts[:len(ts)-1]
		}
		for _, t := range ts {
			for range perTemplate {
				m.Docs[i]++
				for _, f := range intake.Features(fill(t, rng)) {
					c := m.Counts[f]
					if c == nil {
						c = make([]int32, len(labels))
						m.Counts[f] = c
					}
					c[i]++
				}
			}
		}
	}
	for f, c := range m.Counts {
		sum := int32(0)
		for _, x := range c {
			sum += x
		}
		if sum < minCount {
			delete(m.Counts, f)
			continue
		}
		for i, x := range c {
			m.Totals[i] += int(x)
		}
	}
	return m
}

var slotRE = regexp.MustCompile(`\{(\w+)\}`)

// fill replaces slots with random values and varies the document: lines
// dropped, common letterhead and footer lines added, case changed.
func fill(t string, rng *rand.Rand) string {
	s := slotRE.ReplaceAllStringFunc(t, func(m string) string { return slot(m[1:len(m)-1], rng) })
	var lines []string
	for _, l := range strings.Split(s, "\n") {
		if rng.Float64() < 0.2 {
			continue // missing line (partial scan, different layout)
		}
		lines = append(lines, l)
	}
	for range rng.IntN(4) {
		lines = append(lines, pick(rng, boilerplate))
	}
	rng.Shuffle(len(lines), func(i, j int) {
		if rng.Float64() < 0.1 {
			lines[i], lines[j] = lines[j], lines[i]
		}
	})
	out := strings.Join(lines, "\n")
	if rng.Float64() < 0.2 {
		out = strings.ToUpper(out)
	}
	return out
}

func pick(rng *rand.Rand, xs []string) string { return xs[rng.IntN(len(xs))] }

func digitsN(rng *rand.Rand, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('0' + rng.IntN(10))
	}
	return string(b)
}

func slot(name string, rng *rand.Rand) string {
	upper := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte('A' + rng.IntN(26))
		}
		return string(b)
	}
	switch name {
	case "name":
		return pick(rng, firstNames) + " " + pick(rng, lastNames)
	case "company":
		return pick(rng, companies)
	case "city":
		return pick(rng, cities)
	case "designation":
		return pick(rng, designations)
	case "dept":
		return pick(rng, depts)
	case "bank":
		return pick(rng, banks)
	case "hospital":
		return pick(rng, hospitals)
	case "month":
		return pick(rng, months)
	case "year":
		return fmt.Sprint(2015 + rng.IntN(12))
	case "date":
		if rng.IntN(2) == 0 {
			return fmt.Sprintf("%02d-%02d-%d", 1+rng.IntN(28), 1+rng.IntN(12), 2015+rng.IntN(12))
		}
		return fmt.Sprintf("%d %s %d", 1+rng.IntN(28), pick(rng, months), 2015+rng.IntN(12))
	case "amount":
		return fmt.Sprintf("%d,%03d", 1+rng.IntN(999), rng.IntN(1000))
	case "empid":
		return upper(2) + digitsN(rng, 5)
	case "pan":
		return upper(3) + "P" + upper(1) + digitsN(rng, 4) + upper(1)
	case "aadhaar":
		return fmt.Sprint(2+rng.IntN(8)) + digitsN(rng, 3) + " " + digitsN(rng, 4) + " " + digitsN(rng, 4)
	case "uan":
		return "100" + digitsN(rng, 9)
	case "acct":
		return digitsN(rng, 11+rng.IntN(5))
	case "ifsc":
		return upper(4) + "0" + digitsN(rng, 6)
	case "plot":
		return fmt.Sprint(1 + rng.IntN(500))
	}
	panic("unknown slot " + name)
}

var (
	firstNames   = []string{"Ravi", "Priya", "Arjun", "Lakshmi", "Suresh", "Ananya", "Mohammed", "Fatima", "Rahul", "Divya", "Venkat", "Meera", "Karan", "Sneha", "Joseph", "Harpreet"}
	lastNames    = []string{"Kumar", "Sharma", "Reddy", "Iyer", "Verma", "Nair", "Khan", "Patel", "Singh", "Das", "Rao", "Gupta", "Fernandes", "Menon"}
	companies    = []string{"Acme Infotech Pvt Ltd", "Sunrise Pharma Limited", "Blue Lotus Finance Ltd", "Nimbus Software Services", "Deccan Steel Works", "Ganga Textiles Pvt Ltd", "Orbit Logistics LLP", "Vista Health Systems"}
	cities       = []string{"Bengaluru", "Hyderabad", "Mumbai", "Chennai", "Pune", "New Delhi", "Kolkata", "Ahmedabad", "Kochi", "Jaipur", "Vijayawada"}
	designations = []string{"Software Engineer", "Senior Analyst", "Sales Manager", "Accountant", "Production Supervisor", "Data Scientist", "HR Executive", "Quality Engineer"}
	depts        = []string{"Engineering", "Finance", "Human Resources", "Sales", "Operations", "Quality Assurance", "Research"}
	banks        = []string{"State Bank of India", "HDFC Bank", "ICICI Bank", "Axis Bank", "Canara Bank", "Kotak Mahindra Bank"}
	hospitals    = []string{"City Care Hospital", "Sunshine Multispeciality Hospital", "Lotus Clinic and Diagnostics", "Apex Medical Centre"}
	months       = []string{"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"}
	boilerplate  = []string{
		"Regd. office: 4th floor, MG Road, Bengaluru 560001",
		"CIN: U72200KA2010PTC012345",
		"This is a computer generated document.",
		"Page 1 of 2",
		"Strictly private and confidential",
		"Tel: 080 4123 4567 | www.example.com",
		"Corporate office: Hitech City, Hyderabad",
	}
)
