// Copyright 2024 The Sigstore Authors.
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

package sign

import (
	"bytes"
	"io"
	"strings"
	"testing"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var data = []byte("qwerty")

func Test_PlainData(t *testing.T) {
	pd := PlainData{Data: data}

	pae := pd.PreAuthEncoding()
	assert.Equal(t, pae, data)

	r, err := pd.PreAuthEncodingReader()
	require.NoError(t, err)
	got, err := io.ReadAll(r)
	require.NoError(t, err)
	assert.Equal(t, data, got)

	bundle := &protobundle.Bundle{}
	pd.Bundle(bundle, data, data, protocommon.HashAlgorithm_SHA2_256)
	assert.NotNil(t, bundle.GetMessageSignature())
	assert.Nil(t, bundle.GetDsseEnvelope())
}

func Test_PlainData_DataReader(t *testing.T) {
	t.Run("DataReader streams bytes and PreAuthEncoding panics", func(t *testing.T) {
		pd := &PlainData{DataReader: bytes.NewReader(data)}
		r, err := pd.PreAuthEncodingReader()
		require.NoError(t, err)
		got, err := io.ReadAll(r)
		require.NoError(t, err)
		assert.Equal(t, data, got)
		assert.Panics(t, func() { _ = pd.PreAuthEncoding() })
	})

	t.Run("empty PlainData reads zero bytes", func(t *testing.T) {
		pd := &PlainData{}
		r, err := pd.PreAuthEncodingReader()
		require.NoError(t, err)
		got, err := io.ReadAll(r)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("both Data and DataReader returns error", func(t *testing.T) {
		pd := &PlainData{Data: data, DataReader: bytes.NewReader(data)}
		_, err := pd.PreAuthEncodingReader()
		require.Error(t, err)
	})
}

func Test_DSSEData(t *testing.T) {
	dsseData := DSSEData{Data: data, PayloadType: "something"}

	pae := dsseData.PreAuthEncoding()
	assert.True(t, strings.HasPrefix(string(pae), "DSSE"))

	r, err := dsseData.PreAuthEncodingReader()
	require.NoError(t, err)
	got, err := io.ReadAll(r)
	require.NoError(t, err)
	assert.Equal(t, pae, got)

	bundle := &protobundle.Bundle{}
	dsseData.Bundle(bundle, data, data, protocommon.HashAlgorithm_SHA2_256)
	assert.Nil(t, bundle.GetMessageSignature())
	assert.NotNil(t, bundle.GetDsseEnvelope())
}
