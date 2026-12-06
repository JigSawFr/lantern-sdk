// SPDX-License-Identifier: MIT

//go:build !unix

package fsx

const noFollow = 0

func setUmask(m int) int { return m }
