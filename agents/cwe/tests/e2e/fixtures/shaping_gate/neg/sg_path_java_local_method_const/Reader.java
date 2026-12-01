import java.io.File;

public class Reader {
    void pickNamed(String name) {
        File target = new File(name); // EXPECT: clean check=cwe.input_validation.path_traversal
    }

    void handle() {
        pickNamed("static.txt");
    }
}
