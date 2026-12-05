<?php
$pdo = new PDO($dsn, $user, $pass);
$term = $_GET['q'];
$rows = $pdo->query("SELECT * FROM posts WHERE title LIKE '%" . $term . "%'")->fetchAll();
foreach ($rows as $r) {
    echo "<li>" . $r['title'] . " - " . $_GET['q'] . "</li>";
}
