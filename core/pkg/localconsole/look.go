package localconsole

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"reflect"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

// Checking every signature of a long record takes seconds, and a person who
// opens the console wants to see what happened now. So the record is read twice
// at the start: first only its words, which the page shows at once and says so,
// and then with the check of each record. What a yes or a rule is drawn from is
// checked first.

// firstLook shows what the journal holds before it is checked.
func (f *feed) firstLook(ctx context.Context, total int64) {
	file, err := os.Open(f.path)
	if err != nil {
		return // readJournal says so.
	}
	defer file.Close()
	reader := bufio.NewReaderSize(io.LimitReader(file, total), 256<<10)
	var offset int64
	var last uint64
	for ctx.Err() == nil {
		line, size, err := readLine(reader, historyLineLimit)
		if err != nil {
			break
		}
		start := offset
		offset += size
		if len(bytes.TrimSpace(line)) == 0 && line != nil {
			continue
		}
		found := glance(line)
		if found.Record != nil {
			if seq := found.Record.Binding.Seq; seq > last+1 {
				found.Missing = seq - last - 1
			}
			last = found.Record.Binding.Seq
		}
		for _, e := range f.entriesOf(found, start, size) {
			e.checked = false
			f.unchecked = append(f.unchecked, e)
		}
	}
	f.mu.Lock()
	for _, e := range f.unchecked {
		f.put(e)
	}
	f.journal.Total, f.journal.Ready = total, true
	f.announce()
	f.mu.Unlock()
	f.sweep()
	f.followWaiting()
}

// glance reads the words of a record and checks nothing.
func glance(line []byte) workstation.CallLine {
	var parts struct {
		Receipt json.RawMessage         `json:"receipt"`
		Binding workstation.CallBinding `json:"binding"`
	}
	if err := json.Unmarshal(line, &parts); err != nil || len(parts.Receipt) == 0 || parts.Binding.BindingVersion != workstation.CallBindingVersion {
		return workstation.CallLine{Problem: "not checked yet"}
	}
	return workstation.CallLine{Record: &workstation.CallRecord{Binding: parts.Binding}}
}

// confirm puts what the check found in the acts that the page has. It is false
// when the check found another record than the first look.
func (f *feed) confirm(found workstation.CallLine, start int64) bool {
	take := func(outcome string) *entry {
		if len(f.unchecked) == 0 || f.unchecked[0].offset != start || outcome != "" && f.unchecked[0].Outcome != outcome {
			return nil
		}
		e := f.unchecked[0]
		f.unchecked = f.unchecked[1:]
		return e
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if found.Missing > 0 {
		gap := take(outcomeMissing)
		if gap == nil || gap.Missing != found.Missing {
			return false
		}
		gap.checked = true
	}
	want := ""
	if found.Record == nil {
		want = outcomeUnreadable
	}
	e := take(want)
	if e == nil || (found.Record == nil) != (e.record == nil) || found.Record != nil && !reflect.DeepEqual(*e.record, found.Record.Binding) {
		return false
	}
	e.checked = true
	if e.Problem != found.Problem {
		if e.record != nil {
			f.journal.Unsound++
		}
		f.rev++
		e.Problem, e.Rev = found.Problem, f.rev
		if before := e.replaces; before != nil {
			f.rev++
			before.Replaced, before.Rev, e.replaces = false, f.rev, nil
			f.byCall[before.record.CallID] = before
		}
		f.announce()
	}
	return true
}
