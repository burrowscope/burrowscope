# SPDX-FileCopyrightText: 2026 HNY Labs LLC
# SPDX-License-Identifier: FSL-1.1-ALv2
#
# dmgbuild settings for the drag-to-Applications installer: the app on the
# left, an arrow (background.png), Applications on the right. Used by
# `make dmg` with -D app=…/BurrowScope.app -D icon=….icns -D background=….png
# (the Pro edition passes its own app; the window is the same).
import os.path

app = defines["app"]  # noqa: F821 (dmgbuild provides `defines`)
appname = os.path.basename(app)

format = "ULFO"  # LZFSE, macOS 10.11 and later (BurrowScope needs 12)
files = [app]
symlinks = {"Applications": "/Applications"}
icon = defines["icon"]  # noqa: F821 (the volume's icon)
background = defines["background"]  # noqa: F821 (background@2x.png beside it is used on Retina)

# The window: 640 x 400, the size of background.png, no toolbar or sidebar.
window_rect = ((200, 140), (640, 400))
default_view = "icon-view"
show_status_bar = False
show_tab_view = False
show_toolbar = False
show_pathbar = False
show_sidebar = False

# Icon centres, matching the arrow in background.svg.
icon_size = 128
text_size = 14
icon_locations = {appname: (160, 175), "Applications": (480, 175)}
hide_extensions = [appname]
