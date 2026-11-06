// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

// Plug-in points for other BurrowScope editions.
//
// /api/state lists an edition's browser modules (edition.scripts); the app
// imports them at startup, and each calls register() with any of:
//
//   groups: ['Name', ...]   sidebar groups to show first, for the views
//                           the edition adds to the report
//   actions(app)            the edition's actions; return an array of
//                             { key, node }       a top-bar button, or
//                             { key, place, label, sub, icon, run }
//                                                 a menu item: place
//                                                 'export' (the Export
//                                                 menu) or 'more' (the
//                                                 "⋯" menu); icon is a
//                                                 name from dom.js's set;
//                                                 run() is called on click.
//                           A key replaces the free edition's "Pro"
//                           placeholder with that key.
//   overviewTop(app)        a node shown above the Overview tiles, or null
//   connect(app)            a node for the connect screen, under "Open a
//                           saved scan", or null
//
// `app` is what the app shares with them (see appHost in app.js). Modules
// build DOM with dom.js's h() like the rest of the app: inventory data only
// ever becomes text.

const plugins = [];

export function register(plugin) {
  plugins.push(plugin);
}

export function registered() {
  return plugins;
}
