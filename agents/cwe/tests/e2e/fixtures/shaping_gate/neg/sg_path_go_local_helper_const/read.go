package m

import "os"

func readNamed(n string) {
	os.ReadFile(n) // EXPECT: clean check=cwe.input_validation.path_traversal
}

func handle() {
	readNamed("static.txt")
}
