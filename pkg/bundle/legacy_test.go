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
	"os"
	"path/filepath"
	"strings"
	"testing"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const legacyCosignBundleJSON = `{"base64Signature":"MEUCIQ==","cert":"LS0tLS1CRUdJTg==",` +
	`"rekorBundle":{"SignedEntryTimestamp":"MEUCIQ==","Payload":{"body":"e30=","integratedTime":1,"logIndex":1,"logID":"00"}}}`

func TestUnmarshalJSONLegacyCosignBundle(t *testing.T) {
	t.Parallel()
	sigstoreBundle, err := os.ReadFile(filepath.Join("..", "testing", "data", "bundles", "othername.sigstore.json"))
	require.NoError(t, err)
	mixed := strings.Replace(string(sigstoreBundle), "{", `{"base64Signature":"MEUCIQ==",`, 1)

	for _, tc := range []struct {
		name   string
		data   string
		legacy bool
	}{
		{name: "legacy cosign bundle", data: legacyCosignBundleJSON, legacy: true},
		{name: "legacy cosign bundle with only a signature", data: `{"base64Signature":"MEUCIQ=="}`, legacy: true},
		{name: "cosign v1.5 bundle with a TUF timestamp", data: `{"base64Signature":"MEUCIQ==","timestamp":{"signatures":[],"signed":{}}}`, legacy: true},
		{name: "empty signature", data: `{"base64Signature":"","cert":"LS0tLS1CRUdJTg=="}`},
		{name: "Sigstore bundle with a stray base64Signature", data: mixed},
		{name: "legacy keys with an extra field", data: `{"base64Signature":"MEUCIQ==","extra":true}`},
		{name: "non-string base64Signature", data: `{"base64Signature":1}`},
		{name: "non-string cert", data: `{"base64Signature":"MEUCIQ==","cert":5}`},
		{name: "non-object rekorBundle", data: `{"base64Signature":"MEUCIQ==","rekorBundle":"x"}`},
		{name: "malformed rekorBundle", data: `{"base64Signature":"MEUCIQ==","rekorBundle":{"Payload":{"logIndex":"one"}}}`},
		{name: "other unknown field", data: `{"foo":"bar"}`},
		{name: "unknown field inside rekorBundle", data: `{"base64Signature":"MEUCIQ==","rekorBundle":{"extra":true}}`},
		{name: "trailing data", data: `{"base64Signature":"MEUCIQ=="} {}`},
		{name: "JSON array", data: `[]`},
		{name: "JSON null", data: `null`},
		{name: "empty input", data: ``},
		{name: "not JSON", data: `not json`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// The error protojson returns on its own.
			parseErr := protojson.Unmarshal([]byte(tc.data), new(protobundle.Bundle))
			require.Error(t, parseErr)

			var b Bundle
			err := b.UnmarshalJSON([]byte(tc.data))
			require.Error(t, err)
			if !tc.legacy {
				require.NotErrorIs(t, err, ErrLegacyCosignBundle)
				require.NotErrorIs(t, err, ErrValidation)
				require.Equal(t, parseErr.Error(), err.Error())
				return
			}
			require.ErrorIs(t, err, ErrLegacyCosignBundle)
			require.ErrorIs(t, err, ErrValidation)
			// protojson varies the spacing in its messages on purpose, so
			// compare its message with itself rather than with a literal.
			require.Equal(t, ErrLegacyCosignBundle.Error()+": "+parseErr.Error(), err.Error())
			// Callers can still match the protobuf error.
			require.ErrorIs(t, err, proto.Error)
		})
	}

	t.Run("Sigstore bundle still loads", func(t *testing.T) {
		t.Parallel()
		var b Bundle
		require.NoError(t, b.UnmarshalJSON(sigstoreBundle))
	})

	t.Run("LoadJSONFromPath returns the legacy error", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "legacy.bundle.json")
		require.NoError(t, os.WriteFile(path, []byte(legacyCosignBundleJSON), 0o600))
		_, err := LoadJSONFromPath(path)
		require.ErrorIs(t, err, ErrLegacyCosignBundle)
	})
}
