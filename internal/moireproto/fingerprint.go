package moireproto

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/big"
	"strings"
)

func SafetyNumber(first, second PublicKey) (string, error) {
	firstEncoded, err := first.Marshal()
	if err != nil {
		return "", fmt.Errorf("encode first safety-number key: %w", err)
	}
	secondEncoded, err := second.Marshal()
	if err != nil {
		return "", fmt.Errorf("encode second safety-number key: %w", err)
	}
	if bytes.Compare(firstEncoded, secondEncoded) > 0 {
		firstEncoded, secondEncoded = secondEncoded, firstEncoded
	}

	input := make([]byte, 0, len(firstEncoded)+len(secondEncoded)+24)
	input = append(input, "MOIRE-SAFETY-NUMBER-V1"...)
	input = append(input, 0)
	input = append(input, firstEncoded...)
	input = append(input, 0)
	input = append(input, secondEncoded...)
	digest := sha256.Sum256(input)
	clear(input)

	const digits = 20
	modulus := new(big.Int).Exp(big.NewInt(10), big.NewInt(digits), nil)
	number := new(big.Int).Mod(new(big.Int).SetBytes(digest[:]), modulus).String()
	number = strings.Repeat("0", digits-len(number)) + number
	return number[:5] + " " + number[5:10] + " " + number[10:15] + " " + number[15:], nil
}
