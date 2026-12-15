# line_skip
The distance in pixels from one line of text to the next.

`int text_font::line_skip;`

## Remarks:
A value below 0 puts each line of a wrapped text above the one before it: an underlined or struck through wrapped render of more than one line is refused then (an empty graphic), and every other render and measurement is made as usual.
