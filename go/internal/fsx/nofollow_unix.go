// SPDX-License-Identifier: MIT

//go:build unix

package fsx

import "syscall"

const noFollow = syscall.O_NOFOLLOW

func setUmask(m int) int { return syscall.Umask(m) }
