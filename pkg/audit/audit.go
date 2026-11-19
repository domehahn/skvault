package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

type Event struct {
	Timestamp   time.Time `json:"timestamp"`
	Action      string    `json:"action"` // ISSUE, ACCESS, REVOKE
	LeaseID     string    `json:"lease_id"`
	SkillDigest string    `json:"skill_digest"`
	SecretName  string    `json:"secret_name"`
	Details     string    `json:"details,omitempty"`
	PrevHash    string    `json:"prev_hash"`
	Hash        string    `json:"hash"`
}

func CreateEvent(action, leaseID, skillDigest, secretName, details, prevHash string) *Event {
	now := time.Now().UTC()
	payload := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s", now.Format(time.RFC3339Nano), action, leaseID, skillDigest, secretName, details, prevHash)
	h := sha256.Sum256([]byte(payload))
	hashStr := hex.EncodeToString(h[:])

	return &Event{
		Timestamp:   now,
		Action:      action,
		LeaseID:     leaseID,
		SkillDigest: skillDigest,
		SecretName:  secretName,
		Details:     details,
		PrevHash:    prevHash,
		Hash:        hashStr,
	}
}
