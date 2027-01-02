package upload

import "sort"

// BalancedAssignment is an explicit opt-in for directly signed equal-weight
// plans. The empty assignment keeps the original per-part rendezvous rule.
const BalancedAssignment = "balanced-v1"

// balancedSlots runs once when opening a verified plan. Tasks returns fresh,
// deduplicated physical parts. Scheduling this copy leaves the worker's source
// read order intact. A group of N parts contributes exactly one to each worker.
// Within a group, match the largest part to the least loaded worker first.
func balancedSlots(tasks []Task, workers int) map[string]int {
	if workers < 1 {
		return nil
	}
	sort.Slice(tasks, func(i, j int) bool {
		a, b := tasks[i].Part, tasks[j].Part
		if a.Bytes != b.Bytes {
			return a.Bytes > b.Bytes
		}
		return a.ID < b.ID
	})
	load := make([]int64, workers)
	order := make([]int, workers)
	for i := range order {
		order[i] = i
	}
	slots := make(map[string]int, len(tasks))
	for start := 0; start < len(tasks); start += workers {
		sort.Slice(order, func(i, j int) bool {
			a, b := order[i], order[j]
			if load[a] != load[b] {
				return load[a] < load[b]
			}
			return a < b
		})
		for i, task := range tasks[start:min(start+workers, len(tasks))] {
			w := order[i]
			slots[task.Part.ID] = w
			load[w] += int64(task.Part.Bytes)
		}
	}
	return slots
}
