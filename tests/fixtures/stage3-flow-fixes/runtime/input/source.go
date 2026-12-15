package input

import "os"

func Read() string { return os.Getenv("APP_LABEL") }
