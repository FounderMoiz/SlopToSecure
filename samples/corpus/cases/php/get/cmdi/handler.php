<?php

function handle()
{
    $v = $_GET['v'];
    system('ping -c 1 ' . $v);
}
