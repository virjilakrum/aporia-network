package mempool

import (
	"context"
	"errors"
	"time"

	"github.com/aporia-zero/network/pkg/types"
)

var (
	ErrInvalidTransaction    = errors.New("invalid transaction")
	ErrTemporaryFailure      = errors.New("temporary failure")
	errHandlerNotImplemented = errors.New("transaction handler is not implemented")
)

type Validator interface {
	ValidateTransaction(tx *types.Transaction) error
}

type HandlerConfig struct {
	MaxBatchSize      int
	ProcessingTimeout time.Duration
	BatchTimeout      time.Duration
	RetryAttempts     int
	RetryDelay        time.Duration
}

type TransactionHandler struct{}

func NewTransactionHandler(config *HandlerConfig, validator Validator) *TransactionHandler {
	return &TransactionHandler{}
}

func (h *TransactionHandler) ProcessTransaction(tx *types.Transaction) error {
	return errHandlerNotImplemented
}

func (h *TransactionHandler) ProcessTransactionWithContext(ctx context.Context, tx *types.Transaction) error {
	return errHandlerNotImplemented
}

func (h *TransactionHandler) GetTransactionStatus(hash types.Hash) (types.TxStatus, error) {
	return 0, errHandlerNotImplemented
}
