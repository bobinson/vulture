<?php
function show($n) {
    readfile($n); // EXPECT: finding check=cwe.input_validation.path_traversal
}

show($_GET["f"]);
