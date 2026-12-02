package m

import (
	"net/http"
	"os"
)

func readNamed(n string) {
	os.ReadFile(n) // EXPECT: finding check=cwe.input_validation.path_traversal
}

func handle(r *http.Request) {
	readNamed(r.FormValue("f"))
}
