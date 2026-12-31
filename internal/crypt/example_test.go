// SPDX-License-Identifier: MIT

package crypt_test

import (
	"fmt"

	"github.com/maarten-boot/amrta/internal/compress"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/hash"
)

// Full mode: private per client; the ID depends on the client's keys.
func ExampleKeys_SealFull() {
	mk, err := crypt.NewMasterKey()
	if err != nil {
		panic(err)
	}
	k := crypt.Derive(mk)
	defer k.Wipe()

	data := []byte("secret chunk")
	id, env := k.SealFull(hash.Sum(data), data, compress.None)
	fmt.Println(len(env) == len(data)+crypt.Overhead)

	got, _, err := k.Open(id, env)
	fmt.Println(err, string(got))
	// Output:
	// true
	// <nil> secret chunk
}

// Shared mode: convergent; two clients produce the same block, and the server
// can check the ID without any key.
func ExampleSealShared() {
	data := []byte("common file")
	ck := hash.Sum(data)
	id1, env1 := crypt.SealShared(ck, nil, data, compress.None)
	id2, _ := crypt.SealShared(ck, nil, data, compress.None)
	fmt.Println(id1 == id2, crypt.VerifyShared(id1, env1))

	got, _, err := crypt.OpenShared(ck, nil, id1, env1)
	fmt.Println(err, string(got))
	// Output:
	// true <nil>
	// <nil> common file
}

// A key file wraps the master key under a passphrase and a recovery key.
func ExampleKeyFile() {
	mk, _ := crypt.NewMasterKey()
	kf := crypt.NewKeyFile()
	fast := crypt.Argon2Params{Time: 1, MemoryKiB: 8 << 10, Threads: 1} // example only; use DefaultArgon2
	if err := kf.AddPassphrase(mk, []byte("correct horse"), fast); err != nil {
		panic(err)
	}
	recovery, _ := kf.AddRecovery(mk)

	b, _ := kf.Marshal()
	kf2, _ := crypt.UnmarshalKeyFile(b)
	a, err1 := kf2.Unlock([]byte("correct horse"))
	r, err2 := kf2.UnlockRecovery(recovery)
	_, err3 := kf2.Unlock([]byte("wrong"))
	fmt.Println(err1, err2, a == mk, r == mk)
	fmt.Println(err3)
	// Output:
	// <nil> <nil> true true
	// crypt: authentication failed
}
