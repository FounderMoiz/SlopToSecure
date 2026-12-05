<?php

function handle()
{
    $v = $_GET['v'];
    $html = file_get_contents($v);
}
