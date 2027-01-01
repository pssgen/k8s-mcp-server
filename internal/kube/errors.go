package kube

import (
	"context"
	"encoding/json"
	"errors"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// Error codes returned to agents.
const (
	CodeForbidden    = "forbidden"
	CodeNotFound     = "not_found"
	CodeInvalidInput = "invalid_input"
	CodeRefused      = "refused_by_policy"
	CodeConflict     = "conflict"
	CodeTokenInvalid = "confirmation_token_invalid"
	CodeDeclined     = "declined_by_user"
	CodeTimeout      = "timeout"
	CodeUnavailable  = "not_available"
	CodeCluster      = "cluster_error"
	CodeInternal     = "internal_error"
)

// Error is the one error shape tools return. Error() is JSON because MCP
// tool errors are delivered to the agent as text.
type Error struct {
	Code              string       `json:"code"`
	Message           string       `json:"message"`
	MissingPermission []Permission `json:"missing_permissions,omitempty"`
	Hint              string       `json:"hint,omitempty"`
}

func (e *Error) Error() string {
	b, err := json.Marshal(struct {
		Error *errorBody `json:"error"`
	}{(*errorBody)(e)})
	if err != nil {
		return e.Message
	}
	return string(b)
}

// errorBody drops the Error method so that marshaling is plain.
type errorBody Error

// NewError builds an Error that has no missing permissions to report.
func NewError(code, message, hint string) *Error {
	return &Error{Code: code, Message: message, Hint: hint}
}

// WrapError converts any error to an *Error, classifying API failures.
func WrapError(err error) *Error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	msg := Redact(err.Error())
	switch {
	case apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err):
		return NewError(CodeForbidden, msg, "The server's Kubernetes identity lacks access. Run check_permissions.")
	case apierrors.IsNotFound(err):
		return NewError(CodeNotFound, msg, "Check the name and namespace, for example with list_pods.")
	case apierrors.IsConflict(err):
		return NewError(CodeConflict, msg, "The object changed. Request a new preview.")
	case apierrors.IsInvalid(err) || apierrors.IsBadRequest(err):
		return NewError(CodeInvalidInput, msg, "")
	case errors.Is(err, context.DeadlineExceeded) || apierrors.IsTimeout(err) || apierrors.IsServerTimeout(err):
		return NewError(CodeTimeout, msg, "The cluster did not answer in time. Narrow the request or raise --request-timeout.")
	}
	return NewError(CodeCluster, msg, "")
}
