package lib

func Called()    {}
func NotCalled() {}

type Reader struct{}

func (*Reader) Read() {}

type Writer struct{}

func (Writer) Read() {}
