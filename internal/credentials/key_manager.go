package credentials

func NewKeyManager() *KeyManager {
	return &KeyManager{}
}

type KeyManager struct {
}

func (m *KeyManager) GetKeyByID(id string) (string, error) {
	return "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", nil
}

// func GenerateAccessKeyID() (string, error) {
// 	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
// 	const prefix = "S3LT"
// 	const length = 16

// 	result := make([]byte, length)

// 	for i := range result {
// 		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
// 		if err != nil {
// 			return "", err
// 		}

// 		result[i] = alphabet[n.Int64()]
// 	}

// 	return prefix + string(result), nil
// }
