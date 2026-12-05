<?php

function handle()
{
    $v = $_POST['v'];
    $r = mysqli_query($conn, "SELECT * FROM t WHERE c = '" . $v . "'");
}
