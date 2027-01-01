// SPDX-License-Identifier: Apache-2.0
/*
Copyright (C) 2026 The Falco Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package kafka

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newTestKeyPair(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "falco"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)

	if err != nil {
		t.Fatal(err)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)

	if err != nil {
		t.Fatal(err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func writeTestFile(t *testing.T, name string, data []byte) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)

	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func TestNewDialer(t *testing.T) {
	certPEM, keyPEM := newTestKeyPair(t)
	certPath := writeTestFile(t, "user.pem", certPEM)
	keyPath := writeTestFile(t, "key.pem", keyPEM)
	combinedPath := writeTestFile(t, "combined.pem", append(append([]byte{}, certPEM...), keyPEM...))
	invalidPath := writeTestFile(t, "invalid.pem", []byte("not a certificate"))

	tests := []struct {
		name    string
		config  TlsConfig
		wantTLS bool
		wantErr bool
	}{
		{
			name:   "no TLS config",
			config: TlsConfig{},
		},
		{
			name:    "certificate and key in separate files",
			config:  TlsConfig{CaCertPath: certPath, UserCertPath: certPath, UserKeyPath: keyPath},
			wantTLS: true,
		},
		{
			name:    "certificate and key in the same file, no key path",
			config:  TlsConfig{CaCertPath: certPath, UserCertPath: combinedPath},
			wantTLS: true,
		},
		{
			name:    "invalid CA certificate",
			config:  TlsConfig{CaCertPath: invalidPath, UserCertPath: combinedPath, UserKeyPath: keyPath},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plugin := &Plugin{pluginConfig: PluginConfig{TlsConfig: tt.config}}
			dialer, err := plugin.newDialer()

			if (err != nil) != tt.wantErr {
				t.Fatalf("newDialer() error = %v, wantErr %v", err, tt.wantErr)
			}

			if gotTLS := dialer != nil && dialer.TLS != nil; gotTLS != tt.wantTLS {
				t.Fatalf("newDialer() TLS enabled = %v, want %v", gotTLS, tt.wantTLS)
			}
		})
	}
}
