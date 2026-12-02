import java.io.File;
import javax.servlet.http.HttpServletRequest;

public class Reader {
    void pickNamed(String name) {
        File target = new File(name); // EXPECT: finding check=cwe.input_validation.path_traversal
    }

    void handle(HttpServletRequest req) {
        pickNamed(req.getParameter("f"));
    }
}
