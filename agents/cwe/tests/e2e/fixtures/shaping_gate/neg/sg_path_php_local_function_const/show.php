<?php
function show($n) {
    readfile($n); // EXPECT: clean check=cwe.input_validation.path_traversal
}

show("static.txt");
