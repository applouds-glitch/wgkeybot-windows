//go:build !windows

package dnstun

func sealTicketFile(data []byte) ([]byte, error) { return data, nil }

func openTicketFile(data []byte) ([]byte, error) { return data, nil }
