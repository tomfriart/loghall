//go:build !unix

package main

func ownTree(root string, uid, gid int) error { return nil }
