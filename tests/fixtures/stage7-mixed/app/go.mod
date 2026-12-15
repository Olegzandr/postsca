module example.org/stage7-board

go 1.26.0

require (
    example.org/demo-recorder v0.0.0
    example.org/stage6-event-capture v0.0.0
)

replace example.org/demo-recorder => ../../stage6-protection/shared
replace example.org/stage6-event-capture => ../../stage6-sequence/capture
