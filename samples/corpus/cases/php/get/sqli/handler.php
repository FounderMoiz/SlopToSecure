<?php

function handle()
{
    $v = $_GET['v'];
    $r = mysqli_query($conn, "SELECT * FROM t WHERE c = '" . $v . "'");
}
