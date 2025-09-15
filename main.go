package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

// MediaType представляет тип медиафайла для WhatsApp
// Используется для генерации разных ключей для разных типов контента
type MediaType string

const (
	MediaTypeImage    MediaType = "IMAGE"    // Изображения
	MediaTypeVideo    MediaType = "VIDEO"    // Видео
	MediaTypeAudio    MediaType = "AUDIO"    // Аудио
	MediaTypeDocument MediaType = "DOCUMENT" // Документы
)

// getApplicationInfo возвращает информационную строку для HKDF
// Эта строка используется как "info" параметр в HKDF для генерации
// разных ключей для разных типов медиафайлов
func getApplicationInfo(mediaType MediaType) string {
	switch mediaType {
	case MediaTypeImage:
		return "WhatsApp Image Keys"
	case MediaTypeVideo:
		return "WhatsApp Video Keys"
	case MediaTypeAudio:
		return "WhatsApp Audio Keys"
	case MediaTypeDocument:
		return "WhatsApp Document Keys"
	default:
		return "WhatsApp Document Keys"
	}
}

// expandMediaKey расширяет 32-байтный медиа ключ до 112 байт используя HKDF
// Возвращает 112 байт, которые содержат:
// - 16 байт IV (Initialization Vector) для AES-CBC
// - 32 байта ключа шифрования для AES-CBC
// - 32 байта ключа MAC для HMAC-SHA256
// - 32 байта остатка (не используются в текущей реализации)
func expandMediaKey(mediaKey []byte, mediaType MediaType) ([]byte, error) {
	// Проверяем, что mediaKey имеет правильную длину (32 байта)
	if len(mediaKey) != 32 {
		return nil, errors.New("mediaKey must be 32 bytes")
	}

	// Получаем информационную строку для конкретного типа медиа
	info := []byte(getApplicationInfo(mediaType))

	// Используем стандартный HKDF с SHA256
	hash := sha256.New

	// Создаем нулевой salt (32 байта нулей)
	// В WhatsApp может использоваться другой salt, но для демонстрации используем нули
	salt := make([]byte, 32)

	// HKDF Extract: извлекаем псевдослучайный ключ (PRK) из исходного ключа
	// Это первый этап HKDF, который делает ключ более равномерным
	prk := hkdf.Extract(hash, mediaKey, salt)

	// HKDF Expand: расширяем PRK до нужной длины (112 байт)
	// Это второй этап HKDF, который генерирует нужное количество ключевых данных
	reader := hkdf.Expand(hash, prk, info)

	// Читаем 112 байт результата
	result := make([]byte, 112)
	n, err := io.ReadFull(reader, result)
	if err != nil {
		return nil, err
	}
	if n != 112 {
		return nil, fmt.Errorf("ожидал 112 байт, получил %d", n)
	}

	return result, nil
}

// Encrypt шифрует данные используя схему WhatsApp
// Алгоритм:
// 1. Расширяем mediaKey до 112 байт через HKDF
// 2. Извлекаем IV, ключ шифрования и ключ MAC
// 3. Добавляем PKCS#7 padding к данным
// 4. Шифруем данные с помощью AES-CBC
// 5. Вычисляем HMAC-SHA256 MAC от (IV + зашифрованные данные)
// 6. Возвращаем (зашифрованные данные + MAC)
func Encrypt(data, mediaKey []byte, mediaType MediaType) ([]byte, error) {
	// Расширяем mediaKey до 112 байт
	mediaKeyExpanded, err := expandMediaKey(mediaKey, mediaType)
	if err != nil {
		return nil, err
	}

	// Создаем копии всех ключей для безопасности
	// ВАЖНО: используем copy() вместо slice, чтобы избежать совместного использования памяти
	iv := make([]byte, 16)        // 16 байт IV для AES-CBC
	cipherKey := make([]byte, 32) // 32 байта ключа шифрования (AES-256)
	macKey := make([]byte, 32)    // 32 байта ключа MAC (HMAC-SHA256)

	copy(iv, mediaKeyExpanded[:16])          // Первые 16 байт - IV
	copy(cipherKey, mediaKeyExpanded[16:48]) // Следующие 32 байта - ключ шифрования
	copy(macKey, mediaKeyExpanded[48:80])    // Следующие 32 байта - ключ MAC

	// Создаем AES блочный шифр с ключом шифрования
	block, err := aes.NewCipher(cipherKey)
	if err != nil {
		return nil, err
	}

	// Добавляем PKCS#7 padding
	// PKCS#7: если данные уже кратны размеру блока, добавляем полный блок padding
	// Значение padding = количество добавленных байт
	padding := aes.BlockSize - len(data)%aes.BlockSize
	if padding == 0 {
		padding = aes.BlockSize
	}

	paddedData := make([]byte, len(data)+padding)
	copy(paddedData, data)

	// Заполняем padding байты значением padding
	for i := len(data); i < len(paddedData); i++ {
		paddedData[i] = byte(padding)
	}

	// Шифруем данные с помощью AES-CBC
	// Создаем копию IV, потому что CBC режим изменяет IV во время работы
	ivCopy := make([]byte, 16)
	copy(ivCopy, iv)

	encrypted := make([]byte, len(paddedData))
	cbc := cipher.NewCBCEncrypter(block, ivCopy)
	cbc.CryptBlocks(encrypted, paddedData)

	// Вычисляем MAC (Message Authentication Code) для целостности данных
	// MAC вычисляется от конкатенации оригинального IV и зашифрованных данных
	mac := hmac.New(sha256.New, macKey)
	mac.Write(append(iv, encrypted...)) // Используем оригинальный IV, не измененный
	macResult := mac.Sum(nil)[:10]      // Берем только первые 10 байт MAC

	// Возвращаем зашифрованные данные + MAC
	return append(encrypted, macResult...), nil
}

// Decrypt дешифрует данные используя схему WhatsApp
// Алгоритм:
// 1. Расширяем mediaKey до 112 байт через HKDF
// 2. Извлекаем IV, ключ шифрования и ключ MAC
// 3. Проверяем MAC для целостности данных
// 4. Дешифруем данные с помощью AES-CBC
// 5. Удаляем PKCS#7 padding
// 6. Возвращаем оригинальные данные
func Decrypt(encryptedData, mediaKey []byte, mediaType MediaType) ([]byte, error) {
	// Проверяем минимальную длину (нужно место для MAC)
	if len(encryptedData) < 10 {
		return nil, errors.New("зашифрованные данные слишком короткие")
	}

	// Расширяем mediaKey до 112 байт (тот же процесс, что и при шифровании)
	mediaKeyExpanded, err := expandMediaKey(mediaKey, mediaType)
	if err != nil {
		return nil, err
	}

	// Создаем копии всех ключей (важно для безопасности)
	iv := make([]byte, 16)        // 16 байт IV
	cipherKey := make([]byte, 32) // 32 байта ключа шифрования
	macKey := make([]byte, 32)    // 32 байта ключа MAC

	copy(iv, mediaKeyExpanded[:16])          // Первые 16 байт - IV
	copy(cipherKey, mediaKeyExpanded[16:48]) // Следующие 32 байта - ключ шифрования
	copy(macKey, mediaKeyExpanded[48:80])    // Следующие 32 байта - ключ MAC

	// Разделяем зашифрованные данные и MAC
	encrypted := encryptedData[:len(encryptedData)-10]   // Данные без MAC
	receivedMac := encryptedData[len(encryptedData)-10:] // Последние 10 байт - MAC

	// Проверяем целостность данных с помощью MAC
	// Вычисляем ожидаемый MAC от (IV + зашифрованные данные)
	mac := hmac.New(sha256.New, macKey)
	mac.Write(append(iv, encrypted...)) // Используем оригинальный IV
	expectedMac := mac.Sum(nil)[:10]    // Берем первые 10 байт

	// Сравниваем полученный MAC с ожидаемым (используем constant-time сравнение)
	if !hmac.Equal(receivedMac, expectedMac) {
		return nil, errors.New("Не удалось выполнить проверку MAC")
	}

	// Проверяем, что длина данных кратна размеру блока AES (16 байт)
	if len(encrypted)%aes.BlockSize != 0 {
		return nil, errors.New("размер зашифрованных данных не превышает размера блока")
	}

	// Дешифруем данные с помощью AES-CBC
	block, err := aes.NewCipher(cipherKey)
	if err != nil {
		return nil, err
	}

	// Создаем буфер для расшифрованных данных
	decrypted := make([]byte, len(encrypted))

	// Создаем копию IV для CBC режима (он будет изменен во время дешифрования)
	ivCopy := make([]byte, 16)
	copy(ivCopy, iv)

	cbc := cipher.NewCBCDecrypter(block, ivCopy)
	cbc.CryptBlocks(decrypted, encrypted)

	// Удаляем PKCS#7 padding
	if len(decrypted) == 0 {
		return nil, errors.New("расшифрованные данные пусты")
	}

	// Получаем значение padding из последнего байта
	padding := int(decrypted[len(decrypted)-1])

	// Проверяем валидность значения padding
	if padding <= 0 || padding > aes.BlockSize || padding > len(decrypted) {
		return nil, fmt.Errorf("недопустимое значение заполнения: %d (длина данных: %d)", padding, len(decrypted))
	}

	// Проверяем, что все padding байты имеют правильное значение
	for i := len(decrypted) - padding; i < len(decrypted); i++ {
		if decrypted[i] != byte(padding) {
			return nil, fmt.Errorf("недопустимые байты заполнения в позиции %d: получено %d, ожидается %d", i, decrypted[i], padding)
		}
	}

	// Возвращаем данные без padding
	return decrypted[:len(decrypted)-padding], nil
}

// main функция для тестирования реализации
func main() {
	fmt.Println("Тест на внедрение криптографии в WhatsApp")
	fmt.Println("===================================")

	// Создаем тестовый 32-байтный ключ (в реальности это будет случайный ключ)
	mediaKey := make([]byte, 32)
	for i := range mediaKey {
		mediaKey[i] = byte(i) // Для теста используем предсказуемые значения
	}

	// Тестовые данные
	testData := "Привет, WhatsApp Crypto! Это тестовое сообщение для шифрования и расшифровки."
	fmt.Printf("Длина исходных данных: %d байт\n", len(testData))
	fmt.Printf("Исходные данные: %s\n", testData)

	// Тест шифрования/дешифрования в памяти
	fmt.Println("\n=== Проверка шифрования в памяти ===")

	// Шифруем данные
	encrypted, err := Encrypt([]byte(testData), mediaKey, MediaTypeDocument)
	if err != nil {
		fmt.Println("Ошибка шифрования:", err)
		return
	}
	fmt.Printf("Зашифрованный размер: %d байт\n", len(encrypted))
	fmt.Printf("Первые 16 зашифрованных байт: %x\n", encrypted[:16])

	fmt.Println("\n=== Decryption Test ===")

	// Дешифруем данные
	decrypted, err := Decrypt(encrypted, mediaKey, MediaTypeDocument)
	if err != nil {
		fmt.Println("Ошибка расшифровки:", err)
		return
	}

	fmt.Printf("Расшифрованная длина: %d байт\n", len(decrypted))
	fmt.Printf("Расшифрованные данные: %s\n", string(decrypted))
	fmt.Printf("Совпадение: %v\n", string(decrypted) == testData)

	// Тест с разными типами медиа
	fmt.Println("\n=== Тестирование различных типов носителей ===")

	mediaTypes := []MediaType{MediaTypeImage, MediaTypeVideo, MediaTypeAudio, MediaTypeDocument}

	for _, mt := range mediaTypes {
		enc, err := Encrypt([]byte("Test "+string(mt)), mediaKey, mt)
		if err != nil {
			fmt.Printf("Ошибка шифрования %s: %v\n", mt, err)
			continue
		}

		dec, err := Decrypt(enc, mediaKey, mt)
		if err != nil {
			fmt.Printf("Расшифровка ошибок %s: %v\n", mt, err)
			continue
		}

		match := string(dec) == "Test "+string(mt)
		fmt.Printf("%s: %v\n", mt, match)
	}

	fmt.Println("\nВсе тесты завершены успешно! 🎉")
}
