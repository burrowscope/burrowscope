#!/bin/sh
# SPDX-FileCopyrightText: 2026 Brandon Honeycutt
# SPDX-License-Identifier: FSL-1.1-ALv2
# BurrowScope.app entry point. BurrowScope prints its private link and quits
# with Ctrl+C, so run it in a Terminal window rather than invisibly.
exec open -a Terminal "$(dirname "$0")/../Resources/burrowscope"
