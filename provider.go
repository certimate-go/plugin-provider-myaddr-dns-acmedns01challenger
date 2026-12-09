package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	upstream "github.com/go-acme/lego/v5/providers/dns/myaddr"
)

const (
	providerType = "myaddr-dns"
	accessType   = "myaddr-dns"
)

type accessConfig struct {
	PrivateKeysMapping setting `json:"privateKeysMapping"`
}

func (c accessConfig) validate() error {
	if c.PrivateKeysMapping == "" {
		return fmt.Errorf("DNS access config requires %s", "privateKeysMapping")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
	HttpTimeout setting `json:"httpTimeout"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	values := map[string]string{
		"MYADDR_PRIVATE_KEYS_MAPPING": string(access.PrivateKeysMapping),
		"MYADDR_HTTP_TIMEOUT":         string(opts.HttpTimeout),
	}
	if opts.TTL > 0 {
		values["MYADDR_TTL"] = strconv.Itoa(opts.TTL)
	}
	restore, err := withEnvironment(values)
	if err != nil {
		return nil, err
	}
	defer restore()
	return upstream.NewDNSProvider()
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	defaults := upstream.NewDefaultConfig()
	return json.Marshal(map[string]any{
		"propagation_timeout_seconds":          defaults.PropagationTimeout / time.Second,
		"propagation_polling_interval_seconds": defaults.PollingInterval / time.Second,
		"sequential":                           true,
		"sequence_interval_seconds":            defaults.SequenceInterval / time.Second,
	})
}
