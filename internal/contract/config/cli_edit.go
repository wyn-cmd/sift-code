package config

// SetCLIAutoUpdate sets whether the CLI checks for a newer release at startup
// and asks before installing it. User-global only; default false.
func (c *Config) SetCLIAutoUpdate(enabled bool) error {
	c.CLI.AutoUpdate = enabled
	return nil
}
