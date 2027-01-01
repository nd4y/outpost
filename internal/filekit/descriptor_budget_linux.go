package filekit

// descriptorBudget counts the remaining bytes of canonical roots and plaintext
// descriptors for one selection, before any directory filtering. Individual
// kit readers pass nil and keep their separate root and descriptor limits.
type descriptorBudget int

func (b *descriptorBudget) charge(n int) error {
	if b == nil {
		return nil
	}
	if n <= 0 || *b > MaxDescriptor || descriptorBudget(n) > *b {
		return ErrInvalid
	}
	*b -= descriptorBudget(n)
	return nil
}
