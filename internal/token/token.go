package token

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"
)

const Version = 1

var (
	ErrInvalidFormat   = errors.New("invalid token format")
	ErrUnsupportedVer  = errors.New("unsupported token version")
	ErrUnknownKey      = errors.New("unknown signing key")
	ErrBadSignature    = errors.New("invalid token signature")
	ErrExpired         = errors.New("token expired")
	ErrNotYetValid     = errors.New("token not yet valid")
	ErrIPMismatch      = errors.New("client ip not allowed for token")
	ErrASNMismatch     = errors.New("client asn not allowed for token")
	ErrInvalidTarget   = errors.New("invalid target url")
	ErrInvalidClientIP = errors.New("invalid client ip")
)

type keyPair struct {
	aesKey  [32]byte
	hmacKey [32]byte
}

// KeyRing manages versioned secrets so keys can be rotated without invalidating
// active downloads.
type KeyRing struct {
	activeID int
	keys     map[int]keyPair
}

// NewKeyRing builds a KeyRing from key ID -> raw secret strings.
func NewKeyRing(activeID int, secrets map[int]string) (*KeyRing, error) {
	if len(secrets) == 0 {
		return nil, errors.New("at least one secret key is required")
	}
	if _, ok := secrets[activeID]; !ok {
		return nil, fmt.Errorf("active key id %d not present in key map", activeID)
	}
	keys := make(map[int]keyPair, len(secrets))
	for id, raw := range secrets {
		if raw == "" {
			return nil, fmt.Errorf("key %d must not be empty", id)
		}
		keys[id] = deriveKeyPair([]byte(raw))
	}
	return &KeyRing{activeID: activeID, keys: keys}, nil
}

func deriveKeyPair(secret []byte) keyPair {
	var kp keyPair
	h1 := sha256.New()
	h1.Write([]byte("dlproxy-aes-v1:"))
	h1.Write(secret)
	copy(kp.aesKey[:], h1.Sum(nil))

	h2 := sha256.New()
	h2.Write([]byte("dlproxy-hmac-v1:"))
	h2.Write(secret)
	copy(kp.hmacKey[:], h2.Sum(nil))
	return kp
}

type claims struct {
	V   int    `json:"v"`
	K   int    `json:"k"`
	I   int64  `json:"i"`
	X   int64  `json:"x"`
	IP  string `json:"ip,omitempty"`
	AS  uint32 `json:"as,omitempty"`
	M   int    `json:"m,omitempty"`
	JTI string `json:"jti,omitempty"`
	F   string `json:"f,omitempty"`
	C   string `json:"c"`
}

// MintRequest describes the parameters embedded into a download token.
type MintRequest struct {
	TargetURL    string
	Filename     string
	ClientIP     string // Optional IP or CIDR prefix (e.g. "203.0.113.0/24")
	ASN          uint32 // Optional client ASN binding
	MaxDownloads int    // Optional max GET count (0 = unlimited)
	TTL          time.Duration
	Now          time.Time
}

// VerifiedToken holds the decrypted target and metadata after validation.
type VerifiedToken struct {
	ID           string
	KeyID        int
	TargetURL    string
	Filename     string
	IssuedAt     time.Time
	ExpiresAt    time.Time
	BoundIP      string
	BoundASN     uint32
	MaxDownloads int
}

// Seal encrypts the target URL and signs the token payload.
func (kr *KeyRing) Seal(req MintRequest) (string, error) {
	if req.TargetURL == "" {
		return "", ErrInvalidTarget
	}
	if req.TTL <= 0 {
		return "", errors.New("ttl must be positive")
	}
	if req.ClientIP != "" {
		if _, err := parseIPOrPrefix(req.ClientIP); err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidClientIP, err)
		}
	}
	if req.MaxDownloads < 0 {
		return "", errors.New("max_downloads must be non-negative")
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var jti string
	if req.MaxDownloads > 0 {
		var rawID [12]byte
		if _, err := io.ReadFull(rand.Reader, rawID[:]); err != nil {
			return "", err
		}
		jti = base64.RawURLEncoding.EncodeToString(rawID[:])
	}

	kp := kr.keys[kr.activeID]
	encrypted, err := encryptAESGCM(kp.aesKey[:], []byte(req.TargetURL))
	if err != nil {
		return "", err
	}

	c := claims{
		V:   Version,
		K:   kr.activeID,
		I:   now.Unix(),
		X:   now.Add(req.TTL).Unix(),
		IP:  req.ClientIP,
		AS:  req.ASN,
		M:   req.MaxDownloads,
		JTI: jti,
		F:   req.Filename,
		C:   base64.RawURLEncoding.EncodeToString(encrypted),
	}
	rawJSON, err := json.Marshal(c)
	if err != nil {
		return "", err
	}

	payload := base64.RawURLEncoding.EncodeToString(rawJSON)
	signingInput := fmt.Sprintf("v%d.%s", Version, payload)
	sig := computeHMAC(kp.hmacKey[:], []byte(signingInput))

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Open verifies the token signature, expiration, and optional IP binding, then
// decrypts the upstream URL.
func (kr *KeyRing) Open(rawToken string, clientIP netip.Addr, now time.Time) (*VerifiedToken, error) {
	return kr.OpenWithASN(rawToken, clientIP, 0, now)
}

// OpenWithASN verifies the token signature, expiration, optional IP binding, and
// optional ASN binding, then decrypts the upstream URL.
func (kr *KeyRing) OpenWithASN(rawToken string, clientIP netip.Addr, clientASN uint32, now time.Time) (*VerifiedToken, error) {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return nil, ErrInvalidFormat
	}
	if parts[0] != fmt.Sprintf("v%d", Version) {
		return nil, ErrUnsupportedVer
	}

	rawJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalidFormat
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, ErrInvalidFormat
	}

	var c claims
	if err := json.Unmarshal(rawJSON, &c); err != nil {
		return nil, ErrInvalidFormat
	}
	if c.V != Version {
		return nil, ErrUnsupportedVer
	}

	kp, ok := kr.keys[c.K]
	if !ok {
		return nil, ErrUnknownKey
	}

	signingInput := parts[0] + "." + parts[1]
	expectedSig := computeHMAC(kp.hmacKey[:], []byte(signingInput))
	if !hmac.Equal(gotSig, expectedSig) {
		return nil, ErrBadSignature
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}
	unixNow := now.Unix()
	if unixNow > c.X {
		return nil, ErrExpired
	}
	// Allow a small 30s clock skew window on issued-at.
	if c.I > unixNow+30 {
		return nil, ErrNotYetValid
	}

	if c.IP != "" {
		prefix, err := parseIPOrPrefix(c.IP)
		if err != nil {
			return nil, ErrInvalidClientIP
		}
		if !clientIP.IsValid() || !prefix.Contains(clientIP.Unmap()) {
			return nil, ErrIPMismatch
		}
	}
	if c.AS != 0 && clientASN != c.AS {
		return nil, ErrASNMismatch
	}

	ciphertext, err := base64.RawURLEncoding.DecodeString(c.C)
	if err != nil {
		return nil, ErrInvalidFormat
	}
	plaintext, err := decryptAESGCM(kp.aesKey[:], ciphertext)
	if err != nil {
		return nil, ErrBadSignature
	}

	return &VerifiedToken{
		ID:           c.JTI,
		KeyID:        c.K,
		TargetURL:    string(plaintext),
		Filename:     c.F,
		IssuedAt:     time.Unix(c.I, 0).UTC(),
		ExpiresAt:    time.Unix(c.X, 0).UTC(),
		BoundIP:      c.IP,
		BoundASN:     c.AS,
		MaxDownloads: c.M,
	}, nil
}

func parseIPOrPrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func computeHMAC(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func encryptAESGCM(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plaintext, nil), nil
}

func decryptAESGCM(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < aead.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	nonce := ciphertext[:aead.NonceSize()]
	data := ciphertext[aead.NonceSize():]
	return aead.Open(nil, nonce, data, nil)
}
