const form = document.querySelector("form");
const button = document.querySelector("button");
const historyList = document.getElementById("history-list");

form.addEventListener("submit", function () {

    button.disabled = true;
    button.innerHTML = "⏳ Detecting...";

});

// Prediction முடிந்த பிறகு History-ல் add செய்ய
window.onload = function () {

    const result = document.querySelector(".normal, .attack");

    if(result){

        const confidence = document.querySelector(".result h3").innerText;

        const item = document.createElement("li");

        item.innerHTML = result.innerText + " - " + confidence;

        historyList.prepend(item);

    }

};