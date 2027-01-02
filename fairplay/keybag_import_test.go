package fairplay

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestGenerateKBSyncWithPayload(t *testing.T) {
	hw := [6]byte{0xfc, 0xb2, 0x14, 0xbc, 0x35, 0xe1}
	blob, payload, err := GenerateKBSyncWithPayload(hw[:], 11553050803, KBSyncDefaultTxType, rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKBSyncWithPayload: %v", err)
	}
	if len(blob) != KBSyncBlobLen {
		t.Fatalf("blob len = %d, want %d", len(blob), KBSyncBlobLen)
	}
	if payload[0]&0x80 != 0 {
		t.Fatalf("SessionID31 MSB must be zero, got 0x%02x", payload[0])
	}
	for i := 4; i < 52; i++ {
		if payload[i] == 0 {
			t.Fatalf("Salt48NZ[%d] must be nonzero", i-4)
		}
	}
}

func TestImportKeybagRejectsInvalidInputs(t *testing.T) {
	var payload [52]byte
	var hw [6]byte
	if _, err := ImportKeybag([]byte{0, 1, 2}, payload, hw, 1); err == nil {
		t.Fatal("expected error for truncated keybag")
	}
	badHdr := make([]byte, 40)
	copy(badHdr[:4], []byte{0x00, 0x08, 0x00, 0x01})
	if _, err := ImportKeybag(badHdr, payload, hw, 1); err == nil {
		t.Fatal("expected error for wrong outer header")
	}
	badAlign := make([]byte, 25)
	copy(badAlign[:4], keybagOuterHeader[:])
	if _, err := ImportKeybag(badAlign, payload, hw, 1); err == nil {
		t.Fatal("expected error for non-multiple-of-16 ciphertext")
	}
	badBody := bytes.Repeat([]byte{0x5a}, 8+48)
	copy(badBody[:4], keybagOuterHeader[:])
	if _, err := ImportKeybag(badBody, payload, hw, 1); err == nil {
		t.Fatal("expected error for corrupted ciphertext")
	}
}
