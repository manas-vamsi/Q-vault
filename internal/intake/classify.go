package intake

import (
	_ "embed"
	"encoding/json"
	"math"
	"strings"
	"sync"
	"unicode"
)

// Model is a multinomial Naive Bayes text classifier: word and word-pair
// counts per document type, learned from example documents by
// internal/intake/train. It runs locally in microseconds and is small
// enough to embed in qvault.
type Model struct {
	Labels []string           `json:"labels"`
	Docs   []int              `json:"docs"`   // training documents per label
	Totals []int              `json:"totals"` // feature occurrences per label
	Counts map[string][]int32 `json:"counts"` // feature -> count per label
}

//go:embed model.json
var modelJSON []byte

var (
	loadOnce sync.Once
	builtin  *Model
	loadErr  error
)

// Builtin is the model shipped with qvault.
func Builtin() (*Model, error) {
	loadOnce.Do(func() {
		builtin = new(Model)
		loadErr = json.Unmarshal(modelJSON, builtin)
	})
	return builtin, loadErr
}

// Unknown is reported when no document type is clearly the best fit.
const Unknown = "unknown"

// minConfidence: below this the type is reported as Unknown.
// ponytail: tuned on held-out examples; recalibrate on real documents.
const minConfidence = 0.6

// temperature turns mean per-feature log-likelihoods into a confidence.
// Plain Naive Bayes posteriors are near 0 or 1 for any long text.
const temperature = 8.0

// Classify returns the document type of text and a confidence in [0, 1].
func (m *Model) Classify(text string) (string, float64) {
	feats := Features(text)
	if len(feats) == 0 {
		return Unknown, 0
	}
	n := len(m.Labels)
	scores := make([]float64, n)
	known := 0
	for _, f := range feats {
		c, ok := m.Counts[f]
		if !ok {
			continue
		}
		known++
		for i := range n {
			scores[i] += math.Log(float64(c[i])+1) - math.Log(float64(m.Totals[i]+len(m.Counts)))
		}
	}
	if known == 0 {
		return Unknown, 0
	}
	best, total := 0, 0.0
	probs := make([]float64, n)
	for i := range n {
		if scores[i] > scores[best] {
			best = i
		}
	}
	for i := range n {
		probs[i] = math.Exp((scores[i] - scores[best]) / float64(known) * temperature)
		total += probs[i]
	}
	conf := probs[best] / total
	if conf < minConfidence {
		return Unknown, conf
	}
	return m.Labels[best], conf
}

// Features turns text into distinct lowercase words and adjacent word pairs.
// Numbers become "#" so amounts and dates don't matter, only that they're there.
func Features(text string) []string {
	words := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	toks := words[:0]
	for _, w := range words {
		if unicode.IsDigit(rune(w[0])) {
			w = "#"
		} else if len(w) < 2 {
			continue
		}
		toks = append(toks, w)
	}
	// Each feature counts once per document, so one repeated word (a table
	// of amounts, a name on every line) can't outweigh the rest.
	out := make([]string, 0, 2*len(toks))
	seen := map[string]bool{}
	add := func(f string) {
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	for i, w := range toks {
		add(w)
		if i > 0 {
			add(toks[i-1] + " " + w)
		}
	}
	return out
}
