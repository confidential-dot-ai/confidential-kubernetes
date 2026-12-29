package taha

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

const (
	kubeEntryKey        = "entry"
	kubeEntryGzipKey    = "entry.gz"
	gzipHeaderBytes     = 10
	gzipFlagExtra       = 1 << 2
	gzipFlagsReserved   = 0xe0
	gzipDisallowedFlags = gzipFlagExtra | gzipFlagsReserved
)

// CompressKubeEntry gzips data at the default level with zeroed header metadata.
func CompressKubeEntry(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("empty entry")
	}
	if len(data) > cdschain.MaxEntryBytes {
		return nil, fmt.Errorf("%w: entry is %d bytes; limit is %d", ErrEntryTooLarge, len(data), cdschain.MaxEntryBytes)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		return nil, fmt.Errorf("compress entry: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("compress entry: %w", err)
	}
	return buf.Bytes(), nil
}

func encodeKubeEntry(hash cdschain.Hash, data []byte) ([]byte, error) {
	gz, err := CompressKubeEntry(data)
	if err != nil {
		return nil, fmt.Errorf("entry %s: %w", hash, err)
	}
	if len(gz) > MaxKubeEntry {
		return nil, fmt.Errorf("%w: compressed entry %s is %d bytes; a ConfigMap holds %d", ErrEntryTooLarge, hash, len(gz), MaxKubeEntry)
	}
	return gz, nil
}

func singleSupportedBinaryValue(cm *corev1.ConfigMap) (string, []byte, bool) {
	if cm == nil || len(cm.BinaryData) != 1 {
		return "", nil, false
	}
	if raw, ok := cm.BinaryData[kubeEntryGzipKey]; ok {
		return kubeEntryGzipKey, raw, true
	}
	if raw, ok := cm.BinaryData[kubeEntryKey]; ok {
		return kubeEntryKey, raw, true
	}
	return "", nil, false
}

func extractEntryConfigMap(cm *corev1.ConfigMap) (string, []byte, error) {
	if cm == nil || len(cm.Data) != 0 {
		return "", nil, errors.New("configmap must have empty data")
	}
	key, raw, ok := singleSupportedBinaryValue(cm)
	if !ok {
		return "", nil, errors.New("configmap must contain exactly one entry or entry.gz binaryData key")
	}
	if len(raw) == 0 || len(raw) > MaxKubeEntry {
		return "", nil, fmt.Errorf("configmap %s is %d bytes; want 1..%d", key, len(raw), MaxKubeEntry)
	}
	return key, raw, nil
}

func decodeEntryBytes(key string, raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw) > MaxKubeEntry {
		return nil, fmt.Errorf("stored %s is %d bytes; want 1..%d", key, len(raw), MaxKubeEntry)
	}
	switch key {
	case kubeEntryKey:
		return raw, nil
	case kubeEntryGzipKey:
		return gunzipEntry(raw)
	default:
		return nil, fmt.Errorf("unsupported configmap entry key %q", key)
	}
}

func decodeEntryConfigMap(cm *corev1.ConfigMap) ([]byte, error) {
	key, raw, err := extractEntryConfigMap(cm)
	if err != nil {
		return nil, err
	}
	return decodeEntryBytes(key, raw)
}

func gunzipEntry(raw []byte) ([]byte, error) {
	if len(raw) < gzipHeaderBytes || raw[3]&gzipDisallowedFlags != 0 {
		return nil, errors.New("invalid gzip entry header")
	}
	// *bytes.Reader implements io.ByteReader so gzip.Reader does not read ahead.
	br := bytes.NewReader(raw)
	zr, err := gzip.NewReader(br)
	if err != nil {
		return nil, fmt.Errorf("gzip entry header: %w", err)
	}
	zr.Multistream(false)
	plain, err := readutil.ReadAll(zr, cdschain.MaxEntryBytes)
	closeErr := zr.Close()
	if err != nil {
		return nil, fmt.Errorf("gunzip entry: %w", err)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close gzip entry: %w", closeErr)
	}
	if br.Len() != 0 {
		return nil, fmt.Errorf("gzip entry has %d trailing bytes", br.Len())
	}
	if len(plain) == 0 {
		return nil, errors.New("gzip entry is empty")
	}
	return plain, nil
}
