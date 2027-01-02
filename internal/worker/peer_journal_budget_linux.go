package worker

import (
	"context"
	"errors"
	"io/fs"
	"strings"

	"github.com/nd4y/outpost/internal/diskbudget"
)

// journalAdmission reserves the pages and index together under the same
// directory as single-file journal writes. Preserve the journal's write order.
func (w *Worker) journalAdmission(prefix string) func(context.Context, []diskbudget.Write) (func(int, bool) error, error) {
	return func(ctx context.Context, writes []diskbudget.Write) (func(int, bool) error, error) {
		if err := w.check(ctx); err != nil {
			return nil, err
		}
		if w.budget == nil {
			return nil, ErrDenied
		}
		if !fs.ValidPath(prefix) || prefix == "." || strings.ContainsAny(prefix, "\\\x00") {
			return nil, diskbudget.ErrInvalid
		}
		scoped := make([]diskbudget.Write, len(writes))
		for i, write := range writes {
			if !fs.ValidPath(write.Name) || write.Name == "." || strings.ContainsAny(write.Name, "/\\\x00") {
				return nil, diskbudget.ErrInvalid
			}
			write.Name = prefix + "/" + write.Name
			scoped[i] = write
		}
		finish, err := w.budget.ReserveJournal(ctx, scoped)
		if err != nil {
			return nil, err
		}
		return func(completed int, uncertain bool) error {
			// A canceled request or a changed volume must not skip settlement.
			return errors.Join(finish(completed, uncertain), w.check(ctx))
		}, nil
	}
}
