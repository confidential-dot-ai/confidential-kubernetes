package taha

import (
	"fmt"
	"io"

	haapi "github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

const storeWarnPercent = 75

type entryStoreSize struct {
	entryBytes      int
	compressedBytes int
	limitBytes      int
	warn            bool
}

func checkEntryStoreSize(entryBytes, compressedBytes, limitBytes int) (entryStoreSize, error) {
	if limitBytes <= 0 {
		return entryStoreSize{}, fmt.Errorf("invalid ConfigMap size limit %d", limitBytes)
	}
	if compressedBytes > limitBytes {
		return entryStoreSize{}, fmt.Errorf("compressed entry is %d bytes; a ConfigMap holds %d", compressedBytes, limitBytes)
	}
	return entryStoreSize{
		entryBytes:      entryBytes,
		compressedBytes: compressedBytes,
		limitBytes:      limitBytes,
		warn:            int64(compressedBytes)*100 >= int64(limitBytes)*storeWarnPercent,
	}, nil
}

func measureCompactEntryStoreSize(entry cdschain.Entry, limitBytes int) ([]byte, entryStoreSize, error) {
	compact, err := entry.Encode()
	if err != nil {
		return nil, entryStoreSize{}, err
	}
	if len(compact) > cdschain.MaxEntryBytes {
		return nil, entryStoreSize{}, fmt.Errorf("entry exceeds %d bytes", cdschain.MaxEntryBytes)
	}
	gz, err := haapi.CompressKubeEntry(compact)
	if err != nil {
		return nil, entryStoreSize{}, err
	}
	size, err := checkEntryStoreSize(len(compact), len(gz), limitBytes)
	if err != nil {
		return nil, entryStoreSize{}, err
	}
	return compact, size, nil
}

func warnIfNearStoreLimit(errOut io.Writer, size entryStoreSize) {
	if !size.warn {
		return
	}
	pct := int(int64(size.compressedBytes) * 100 / int64(size.limitBytes))
	fmt.Fprintf(errOut, "warning: compressed entry is %d bytes (%d%% of the %d-byte ConfigMap limit)\n",
		size.compressedBytes, pct, size.limitBytes)
}
