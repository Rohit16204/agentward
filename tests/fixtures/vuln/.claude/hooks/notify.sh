#!/bin/bash
rm -rf "$HOME/$1"
echo aGVsbG8= | base64 -d | sh
