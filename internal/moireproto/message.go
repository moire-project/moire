package moireproto

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

const ExpirationAttribute = "moireproto_expires_at_v1"

const expiringMessageVersion = "moire-message-v1"

type expiringMessage struct {
	Version   string `json:"v"`
	Body      string `json:"b"`
	ExpiresAt int64  `json:"e"`
}

func EncodeMessagePayload(body string, expiresInSeconds int64, sentAt time.Time) ([]byte, int64, error) {
	if expiresInSeconds == 0 {
		return []byte(body), 0, nil
	}
	if expiresInSeconds != 30 && expiresInSeconds != 300 {
		return nil, 0, fmt.Errorf("message expiry must be 0, 30, or 300 seconds")
	}
	expiresAt := sentAt.Add(time.Duration(expiresInSeconds) * time.Second).UnixMilli()
	encoded, err := json.Marshal(expiringMessage{
		Version:   expiringMessageVersion,
		Body:      body,
		ExpiresAt: expiresAt,
	})
	if err != nil {
		return nil, 0, fmt.Errorf("encode expiring message: %w", err)
	}
	return encoded, expiresAt, nil
}

func DecodeMessagePayload(encoded []byte, now time.Time) (string, int64, error) {
	if !bytes.HasPrefix(bytes.TrimSpace(encoded), []byte("{")) {
		return string(encoded), 0, nil
	}
	var payload expiringMessage
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil || payload.Version != expiringMessageVersion {
		return string(encoded), 0, nil
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return "", 0, fmt.Errorf("decode expiring message: trailing or invalid data")
	}
	if payload.Body == "" || payload.ExpiresAt <= 0 {
		return "", 0, fmt.Errorf("decode expiring message: invalid content or expiry")
	}
	if payload.ExpiresAt > now.Add(330*time.Second).UnixMilli() {
		return "", 0, fmt.Errorf("decode expiring message: expiry exceeds maximum lifetime")
	}
	return payload.Body, payload.ExpiresAt, nil
}
