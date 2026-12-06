// SPDX-License-Identifier: MIT

package server

// SetNonceLimit sets how many live nonces the server keeps before it refuses a new one: the default is
// far above what a test can send.
func SetNonceLimit(s *Server, limit int) { s.nonces.limit = limit }
