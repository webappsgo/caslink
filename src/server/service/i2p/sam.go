package i2p

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var errInvalidKey = errors.New("invalid I2P destination key")

var i2pEncoding = base64Encoding()

func base64Encoding() *base64.Encoding {
	return base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~")
}

func destinationBytes(priv string) ([]byte, error) {
	raw, err := i2pEncoding.DecodeString(strings.TrimSpace(priv))
	if err != nil || len(raw) < 387 {
		return nil, fmt.Errorf("invalid I2P destination key")
	}
	length := 387 + int(binary.BigEndian.Uint16(raw[385:387]))
	if length > len(raw) {
		return nil, fmt.Errorf("invalid I2P destination certificate length")
	}
	return raw[:length], nil
}

func addressFromPriv(priv string) (string, error) {
	destination, err := destinationBytes(priv)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(destination)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(hash[:])) + ".b32.i2p", nil
}

func samDial(ctx context.Context, address string) (net.Conn, *bufio.Reader, error) {
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, nil, err
	}
	reader := bufio.NewReader(conn)
	reply, err := samCommandContext(ctx, conn, reader, 10*time.Second, "HELLO VERSION MIN=3.1 MAX=3.3")
	if err != nil || reply["RESULT"] != "OK" {
		_ = conn.Close()
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("SAM HELLO rejected: %s", reply["RESULT"])
	}
	return conn, reader, nil
}

func samCommandContext(ctx context.Context, conn net.Conn, reader *bufio.Reader, timeout time.Duration, command string) (map[string]string, error) {
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	return samCommand(conn, reader, timeout, command)
}

func samCommand(conn net.Conn, reader *bufio.Reader, timeout time.Duration, command string) (map[string]string, error) {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	if _, err := fmt.Fprintln(conn, command); err != nil {
		return nil, fmt.Errorf("SAM command write failed: %w", err)
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("SAM reply read failed: %w", err)
	}
	return parseSAMFields(strings.TrimSpace(line)), nil
}

func parseSAMFields(line string) map[string]string {
	fields := strings.Fields(line)
	result := make(map[string]string, len(fields))
	if len(fields) > 0 {
		result["__topic"] = fields[0]
	}
	if len(fields) > 1 {
		result["__action"] = fields[1]
	}
	for _, field := range fields[2:] {
		key, value, ok := strings.Cut(field, "=")
		if ok {
			result[key] = strings.Trim(value, `"`)
		}
	}
	return result
}

func probeSAM(ctx context.Context, address string) error {
	conn, reader, err := samDial(ctx, address)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	reply, err := samCommandContext(ctx, conn, reader, 5*time.Second, "QUIT")
	if err != nil {
		return err
	}
	if reply["RESULT"] != "OK" {
		return fmt.Errorf("SAM probe QUIT rejected")
	}
	return nil
}

func loadOrCreateKey(ctx context.Context, address, path string, signatureType, timeoutSeconds int) (string, string, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "", "", fmt.Errorf("create I2P key directory: %w", err)
	}
	if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
		return "", "", err
	}
	if contents, err := os.ReadFile(path); err == nil {
		priv := strings.TrimSpace(string(contents))
		address, err := addressFromPriv(priv)
		if err != nil {
			return "", "", fmt.Errorf("invalid persisted I2P key %s: %w", path, err)
		}
		if err := os.Chmod(path, 0600); err != nil {
			return "", "", err
		}
		return priv, address, nil
	} else if !os.IsNotExist(err) {
		return "", "", fmt.Errorf("read persisted I2P key %s: %w", path, err)
	}
	if timeoutSeconds <= 0 {
		timeoutSeconds = 300
	}
	requestCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSeconds)*time.Second)
	defer cancel()
	conn, reader, err := samDial(requestCtx, address)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = conn.Close() }()
	reply, err := samCommandContext(requestCtx, conn, reader, 10*time.Second,
		fmt.Sprintf("DEST GENERATE SIGNATURE_TYPE=%d", signatureType))
	if err != nil {
		return "", "", err
	}
	priv := reply["PRIV"]
	if reply["__topic"] != "DEST" || reply["__action"] != "REPLY" || priv == "" {
		return "", "", fmt.Errorf("SAM destination generation failed: %s", reply["RESULT"])
	}
	address, err = addressFromPriv(priv)
	if err != nil {
		return "", "", err
	}
	if err := atomicPrivateWrite(path, []byte(priv)); err != nil {
		return "", "", fmt.Errorf("persist I2P destination key: %w", err)
	}
	return priv, address, nil
}

func atomicPrivateWrite(path string, data []byte) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".site-keys-*")
	if err != nil {
		return err
	}
	tmp := file.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	return directory.Sync()
}
