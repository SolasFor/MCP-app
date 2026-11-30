"""SVG paths copied verbatim from docs/design-reference/reference.js."""

PATHS = {
    'home': 'M3 10l9-7 9 7v10H4V10 M9 20v-6h6v6',
    'link': 'M10 13a5 5 0 007 0l3-3a5 5 0 00-7-7l-2 2 M14 11a5 5 0 00-7 0l-3 3a5 5 0 007 7l2-2',
    'bot': 'M5 8h14v12H5z M12 4v4 M9 13h.1 M15 13h.1 M9 17h6 M2 12v4 M22 12v4',
    'device': 'M3 4h18v13H3z M8 21h8 M12 17v4',
    'folder': 'M3 5h7l3 3h8v12H3z',
    'gateway': 'M4 4h16v5H4z M4 15h16v5H4z M7 6.5h.1 M7 17.5h.1 M12 9v6',
    'puzzle': 'M4 4h6a2.5 2.5 0 105 0h5v6a2.5 2.5 0 110 5v5h-6a2.5 2.5 0 10-5 0H4v-6a2.5 2.5 0 100-5z',
    'task': 'M4 5h16v16H4z M8 3v4 M16 3v4 M8 12l2 2 5-5 M8 18h8',
    'shield': 'M12 3l8 3v7c0 4-4 7-8 9-4-2-8-5-8-9V6z M8 12l3 3 5-6',
    'logs': 'M5 3h14v18H5z M8 8h8 M8 12h8 M8 16h5',
    'settings': 'M9 3h6l1 3 3 1 2 4-2 3-1 4-4 2-3-1-4-1-2-4 1-3 1-4z M12 9a3 3 0 100 6 3 3 0 000-6',
    'search': 'M10 4a6 6 0 100 12 6 6 0 000-12 M14.5 14.5L21 21',
    'check': 'M5 12l4 4L19 6',
    'sun': 'M12 7a5 5 0 100 10 5 5 0 000-10 M12 2v2 M12 20v2 M2 12h2 M20 12h2 M5 5l2 2 M17 17l2 2 M5 19l2-2 M17 7l2-2',
    'archive': 'M4 4h16v4H4z M5 8v13h14V8 M10 12h4',
    'download': 'M12 3v12 M7 10l5 5 5-5 M4 16v5h16v-5',
    'info': 'M12 3a9 9 0 100 18 9 9 0 000-18 M12 11v6 M12 7h.1',
    'copy': 'M8 8h12v12H8z M16 8V4H4v12h4',
    'chevron': 'M9 6l6 6-6 6',
}

ALIASES = {
    "connections": "link", "clients": "bot", "devices": "device",
    "workspaces": "folder", "extensions": "puzzle", "tasks": "task",
    "security": "shield", "chevron-right": "chevron",
}
