<?php

function handle()
{
    $v = $_POST['v'];
    $html = file_get_contents($v);
}
