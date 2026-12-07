// Copyright 2026 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package bundle

import (
	"bytes"
	"encoding/json"
	"io"

	"github.com/sigstore/sigstore-go/pkg/tlog"
)

// legacyCosignBundle is cosign's own bundle format, which `sign-blob --bundle`
// wrote by default before cosign v3. It mirrors cosign's LocalSignedPayload and
// RekorBundle types. Cosign v1.5.0 to v1.5.2 also wrote a TUF timestamp.
type legacyCosignBundle struct {
	Base64Signature string `json:"base64Signature"`
	Cert            string `json:"cert,omitempty"`
	RekorBundle     *struct {
		// Cosign has no JSON tags on these two fields, so they keep their Go names.
		SignedEntryTimestamp []byte
		Payload              tlog.RekorPayload
	} `json:"rekorBundle,omitempty"`
	Timestamp json.RawMessage `json:"timestamp,omitempty"`
}

// isLegacyCosignBundle reports whether data decodes as a legacy cosign bundle
// with a signature and no other fields.
func isLegacyCosignBundle(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var legacy legacyCosignBundle
	if err := dec.Decode(&legacy); err != nil {
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		return false
	}
	return legacy.Base64Signature != ""
}
