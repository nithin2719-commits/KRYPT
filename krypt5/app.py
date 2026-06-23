"""KRYPT full-screen TUI — a framed app like AGX / Claude Code.

Layout:  [ header bar ]
         [ transcript (framed, scrolls) ]
         [ input box (framed) ]
         [ status bar ]

On launch it brings every offline MCP server UP in the background (starts the
hexstrike backend if needed, connects KRYPT's hub) so MCP reads "on", and every
