# damping
How quickly high frequencies die away in the reverb, usually between 0 and 1, and taken up to just under 1.25.

`float audio_freeverb_node::damping;`

## Remarks:
The default is 0.25. Values below 0 are treated as 0, and values of 1.25 or more, where the reverb would never die away or grow without end, as just under 1.25. Higher values give a darker, softer sounding room, such as one full of furniture and curtains, and lower values a brighter one with hard walls.
