package authz

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
)

var (
	ErrRevisionSkew        = errors.New("authorization revision skew")
	ErrRegrantRevision     = errors.New("authorization regrant requires a newer revision")
	ErrRevisionUnavailable = errors.New("authorization revision unavailable")
	ErrRevisionPending     = errors.New("authorization revision update is already pending")
)

// AuthorizationRevision is the complete published authorization snapshot.
// Epoch is monotonic within one OpenFGA store; the other fields are the exact
// values that must be copied into new authorization contexts.
type AuthorizationRevision struct {
	StoreID              string `json:"store_id"`
	AuthorizationModelID string `json:"authorization_model_id"`
	IdentityWatermark    string `json:"identity_watermark"`
	ACLWatermark         string `json:"acl_watermark"`
	Epoch                uint64 `json:"epoch"`
}

func (r AuthorizationRevision) Validate() error {
	if err := validateStoreID(r.StoreID); err != nil {
		return err
	}
	if err := validateModelID(r.AuthorizationModelID); err != nil {
		return err
	}
	if err := validateToken("identity_watermark", r.IdentityWatermark); err != nil {
		return err
	}
	if err := validateToken("acl_watermark", r.ACLWatermark); err != nil {
		return err
	}
	if r.Epoch == 0 {
		return fmt.Errorf("%w: authorization epoch must be positive", ErrInvalidRequest)
	}
	return nil
}

func (r AuthorizationRevision) validateAdvance(base AuthorizationRevision) error {
	if err := base.Validate(); err != nil {
		return fmt.Errorf("base revision: %w", err)
	}
	if err := r.Validate(); err != nil {
		return fmt.Errorf("target revision: %w", err)
	}
	if r.StoreID != base.StoreID {
		return fmt.Errorf("%w: authorization revision cannot change stores", ErrInvalidRequest)
	}
	if r.Epoch <= base.Epoch {
		return fmt.Errorf("%w: target epoch %d is not newer than %d", ErrRegrantRevision, r.Epoch, base.Epoch)
	}
	return nil
}

type RevisionPublisher interface {
	Current(context.Context) (AuthorizationRevision, error)
	Reserve(context.Context, AuthorizationRevision, AuthorizationRevision) (RevisionReservation, error)
	Publish(context.Context, RevisionReservation) error
	Abort(RevisionReservation)
}

type RevisionReservation struct {
	ID       string                `json:"id"`
	Expected AuthorizationRevision `json:"expected"`
	Target   AuthorizationRevision `json:"target"`
}

func (r RevisionReservation) Validate() error {
	if err := validateToken("revision reservation ID", r.ID); err != nil {
		return err
	}
	return r.Target.validateAdvance(r.Expected)
}

// AtomicRevisionPublisher is an in-process compare-and-swap publication point.
// A durable implementation can satisfy RevisionPublisher without changing the
// reconciler contract.
type AtomicRevisionPublisher struct {
	mu              sync.RWMutex
	current         AuthorizationRevision
	pending         *RevisionReservation
	nextReservation uint64
}

func NewAtomicRevisionPublisher(initial AuthorizationRevision) (*AtomicRevisionPublisher, error) {
	if err := initial.Validate(); err != nil {
		return nil, err
	}
	return &AtomicRevisionPublisher{current: initial}, nil
}

func (p *AtomicRevisionPublisher) Current(ctx context.Context) (AuthorizationRevision, error) {
	if p == nil || ctx == nil {
		return AuthorizationRevision{}, ErrRevisionUnavailable
	}
	if err := ctx.Err(); err != nil {
		return AuthorizationRevision{}, contextFailure(err)
	}
	p.mu.RLock()
	current := p.current
	p.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return AuthorizationRevision{}, contextFailure(err)
	}
	return current, nil
}

func (p *AtomicRevisionPublisher) Reserve(
	ctx context.Context,
	expected AuthorizationRevision,
	next AuthorizationRevision,
) (RevisionReservation, error) {
	if p == nil || ctx == nil {
		return RevisionReservation{}, ErrRevisionUnavailable
	}
	if err := next.validateAdvance(expected); err != nil {
		return RevisionReservation{}, err
	}
	if err := ctx.Err(); err != nil {
		return RevisionReservation{}, contextFailure(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pending != nil {
		return RevisionReservation{}, ErrRevisionPending
	}
	if p.current != expected {
		return RevisionReservation{}, fmt.Errorf("%w: expected epoch %d, found %d", ErrRevisionSkew, expected.Epoch, p.current.Epoch)
	}
	if err := ctx.Err(); err != nil {
		return RevisionReservation{}, contextFailure(err)
	}
	p.nextReservation++
	reservation := RevisionReservation{
		ID:       "revision-" + strconv.FormatUint(p.nextReservation, 10),
		Expected: expected,
		Target:   next,
	}
	p.pending = &reservation
	return reservation, nil
}

func (p *AtomicRevisionPublisher) Publish(ctx context.Context, reservation RevisionReservation) error {
	if p == nil || ctx == nil {
		return ErrRevisionUnavailable
	}
	if err := reservation.Validate(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return contextFailure(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pending == nil || *p.pending != reservation || p.current != reservation.Expected {
		return ErrRevisionSkew
	}
	if err := ctx.Err(); err != nil {
		return contextFailure(err)
	}
	p.current = reservation.Target
	p.pending = nil
	return nil
}

func (p *AtomicRevisionPublisher) Abort(reservation RevisionReservation) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.pending != nil && *p.pending == reservation {
		p.pending = nil
	}
	p.mu.Unlock()
}

var _ RevisionPublisher = (*AtomicRevisionPublisher)(nil)
