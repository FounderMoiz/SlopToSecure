package com.acme;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;

@RestController
public class UserController {
    private final JdbcTemplate jdbc;

    public UserController(JdbcTemplate jdbc) { this.jdbc = jdbc; }

    @GetMapping("/users")
    public Object find(@RequestParam String name) {
        return jdbc.queryForList("SELECT * FROM users WHERE name = '" + name + "'");
    }

    @PostMapping("/import")
    public String importXml(@RequestBody String xml) throws Exception {
        var doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes()));
        return doc.getDocumentElement().getNodeName();
    }

    @GetMapping("/run")
    public String run(@RequestParam String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd);
        return "ok";
    }
}
